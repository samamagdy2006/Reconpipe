#!/usr/bin/env python3
"""
Recon Automation Pipeline - local dashboard.

Demo mode (default)
    Everything runs on seeded synthetic data: .test hostnames, 10.20.x.x lab
    addresses, twelve runs of history. No network calls, no external tools.
    Pressing "Run recon" simulates a run and writes it to the database, so the
    history, the diff and the attack surface update for real.

Live mode (--live)
    Opt-in. Runs subfinder and dnsx from PATH against the domains that are in
    the authorized scope, and stores the result as a new run. Passive
    enumeration only: no brute force, no fuzzing, no exploitation. Every host
    that comes back is checked against the scope before it is stored.

Public lookup (GET /api/lookup?domain=...)
    Any domain, in or out of scope. Reads public certificate transparency logs
    and public DNS only, and never opens a connection to the hosts it lists.
    Nothing is stored: it is a read-only look at what the internet already
    publishes about a name.

Run it:
    python server.py              # demo, http://127.0.0.1:5000
    python server.py --live       # live, needs subfinder + dnsx on PATH
    python server.py --reset      # rebuild the database from data/seed.json
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import ssl
import random
import re
import shutil
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, wait as futures_wait
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file, send_from_directory

BASE = Path(__file__).resolve().parent
DATA = BASE / "data"
DB_PATH = DATA / "recon.db"
SEED_PATH = DATA / "seed.json"

app = Flask(__name__, static_folder=None)
app.config["JSON_SORT_KEYS"] = False

STATE_LOCK = threading.Lock()
PROGRESS: dict[int, dict] = {}
RUN_LOCK = threading.Lock()
ACTIVE_RUN: dict[str, int | None] = {"id": None}
LIVE = False


# --------------------------------------------------------------------------
# time helpers
# --------------------------------------------------------------------------

def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


# --------------------------------------------------------------------------
# database
# --------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id              INTEGER PRIMARY KEY,
    started_at      TEXT NOT NULL,
    finished_at     TEXT,
    duration_ms     INTEGER NOT NULL DEFAULT 0,
    status          TEXT NOT NULL,              -- complete | partial | failed | running
    mode            TEXT NOT NULL DEFAULT 'demo',
    host_count      INTEGER NOT NULL DEFAULT 0, -- rows in this run (present + removed)
    resolved_count  INTEGER NOT NULL DEFAULT 0,
    new_count       INTEGER NOT NULL DEFAULT 0,
    changed_count   INTEGER NOT NULL DEFAULT 0,
    removed_count   INTEGER NOT NULL DEFAULT 0,
    unresolved_count INTEGER NOT NULL DEFAULT 0,
    note            TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS hosts (
    id        INTEGER PRIMARY KEY,
    run_id    INTEGER NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
    host      TEXT NOT NULL,
    ip        TEXT,
    prev_ip   TEXT,
    records   TEXT NOT NULL DEFAULT '[]',
    found_by  TEXT NOT NULL DEFAULT 'none',
    status    TEXT NOT NULL,                   -- new | changed | removed | unresolved | unchanged
    last_seen TEXT NOT NULL,
    ord       INTEGER NOT NULL DEFAULT 0,
    UNIQUE (run_id, host)
);

CREATE INDEX IF NOT EXISTS idx_hosts_run  ON hosts(run_id, ord);
CREATE INDEX IF NOT EXISTS idx_hosts_stat ON hosts(run_id, status);

CREATE TABLE IF NOT EXISTS scope (
    id       INTEGER PRIMARY KEY,
    domain   TEXT NOT NULL UNIQUE,
    added_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=20)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=8000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def get_setting(conn: sqlite3.Connection, key: str, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except json.JSONDecodeError:
        return row["value"]


def set_setting(conn: sqlite3.Connection, key: str, value) -> None:
    conn.execute(
        "INSERT INTO settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, json.dumps(value)),
    )


# --------------------------------------------------------------------------
# seeding
# --------------------------------------------------------------------------

def make_ip(rng: random.Random) -> str:
    return "10.20.%d.%d" % (rng.randint(1, 12), rng.randint(2, 250))


def build_pool(cfg: dict, rng: random.Random, count: int) -> list[dict]:
    """A deterministic pool of synthetic host records to draw runs from."""
    prefixes = cfg["prefixes"]
    domains = cfg["host_domains"]
    weights = cfg.get("domain_weights", [100] * len(domains))
    record_sets = cfg["record_sets"]
    found_by = cfg["found_by"]

    pool: list[dict] = []
    used: set[str] = set()
    i = 0
    while len(pool) < count:
        prefix = prefixes[i % len(prefixes)]
        suffix = "" if i < len(prefixes) else "-%d" % (i // len(prefixes))
        domain = rng.choices(domains, weights=weights, k=1)[0]
        host = "%s%s.%s" % (prefix, suffix, domain)
        i += 1
        if host in used:
            continue
        used.add(host)
        records = list(rng.choice(record_sets))
        pool.append(
            {
                "host": host,
                "ip": make_ip(rng),
                "records": records,
                "found_by": rng.choice(found_by),
            }
        )
    return pool


def seed_database(conn: sqlite3.Connection) -> None:
    cfg = json.loads(SEED_PATH.read_text())
    rng = random.Random(cfg.get("rng_seed", 11))

    now = utcnow()
    for domain in cfg["scope_domains"]:
        conn.execute(
            "INSERT OR IGNORE INTO scope(domain, added_at) VALUES(?, ?)",
            (domain, iso(now - timedelta(days=21))),
        )

    schedule = cfg["schedule"]
    set_setting(conn, "schedule", schedule)
    set_setting(conn, "flags", cfg["flags"])
    set_setting(conn, "permission", {"on_file": True, "reviewed": "21 Dec", "owner": "lab.acme.test"})

    plan = {row["id"]: row for row in cfg["runs"]}      # id -> run plan
    run_ids = sorted(plan)
    newest, oldest = run_ids[-1], run_ids[0]
    pinned = cfg["pinned_rows"]
    pinned_names = {row["host"] for row in pinned}
    pinned_new = [r["host"] for r in pinned if r["status"] == "new"]
    pinned_changed = [r["host"] for r in pinned if r["status"] == "changed"]
    pinned_unresolved = [r["host"] for r in pinned if r["status"] == "unresolved"]
    pinned_removed = [r["host"] for r in pinned if r["status"] == "removed"]
    pinned_present = [r["host"] for r in pinned if r["status"] not in ("removed", "new")]
    pinned_ip = {r["host"]: r["ip"] for r in pinned if r["ip"]}
    pinned_prev_ip = {r["host"]: r["prev_ip"] for r in pinned if r["prev_ip"]}

    pool = build_pool(cfg, rng, 1800)
    by_host = {p["host"]: p for p in pool}
    for row in pinned:
        base_ip = pinned_prev_ip.get(row["host"]) or pinned_ip.get(row["host"]) or make_ip(rng)
        by_host[row["host"]] = {
            "host": row["host"],
            "ip": base_ip,
            "records": row["records"],
            "found_by": row["found_by"],
        }

    spare = [p["host"] for p in pool if p["host"] not in pinned_names]
    rng.shuffle(spare)

    def take(n: int) -> list[str]:
        if n <= 0:
            return []
        if n > len(spare):
            raise RuntimeError("seed pool exhausted")
        out = spare[:n]
        del spare[:n]
        return out

    # ---- present-host sets, newest run first ----------------------------
    # present(r-1) = present(r) - new(r) + removed(r)
    present: dict[int, list[str]] = {}
    removed: dict[int, list[str]] = {}
    new_by_run: dict[int, list[str]] = {}

    newest_plan = plan[newest]
    new_by_run[newest] = pinned_new + take(newest_plan["new"] - len(pinned_new))
    removed[newest] = pinned_removed + take(newest_plan["removed"] - len(pinned_removed))
    fill = 1277 - len(pinned_present) - len(new_by_run[newest])
    present[newest] = pinned_present + new_by_run[newest] + take(fill)

    for run_id in reversed(run_ids[:-1]):
        newer = run_id + 1
        drop = set(new_by_run[newer])
        present[run_id] = [h for h in present[newer] if h not in drop] + removed[newer]
        removed[run_id] = take(plan[run_id]["removed"])
        if run_id == oldest:
            new_by_run[run_id] = []
        else:
            candidates = [h for h in present[run_id] if h not in pinned_names]
            new_by_run[run_id] = rng.sample(candidates, plan[run_id]["new"])

    # ---- forward pass: addresses, statuses, rows ------------------------
    ip_state: dict[str, str] = {}
    rows_by_run: dict[int, list[tuple]] = {}

    for run_id in run_ids:
        row = plan[run_id]
        if run_id == oldest:
            prev = set(present[run_id])
        else:
            prev = set(present[run_id - 1])
        members = present[run_id]
        member_set = set(members)

        for host in members:
            if host not in ip_state:
                ip_state[host] = by_host[host]["ip"]

        forced = {h for h in pinned_changed} if run_id == newest else set()
        candidates = [h for h in members if h in prev and h not in pinned_names]
        want_changed = max(0, row["changed"] - len(forced))
        changed_hosts = list(forced) + rng.sample(candidates, min(want_changed, len(candidates)))
        prev_ips: dict[str, str] = {}
        for host in changed_hosts:
            prev_ips[host] = ip_state[host]
            ip_state[host] = pinned_ip.get(host) or make_ip(rng)

        new_hosts = member_set - prev
        forced_unres = {h for h in pinned_unresolved} if run_id == newest else set()
        unres_pool = [h for h in members
                      if h not in new_hosts and h not in set(changed_hosts) and h not in pinned_names]
        want_unres = max(0, row["unresolved"] - len(forced_unres))
        unresolved = set(forced_unres) | set(rng.sample(unres_pool, min(want_unres, len(unres_pool))))

        if "started_offset_minutes" in row:
            started = now - timedelta(minutes=row["started_offset_minutes"])
        else:
            started = (now - timedelta(days=row["started_offset_days"])).replace(
                hour=2, minute=0, second=0, microsecond=0
            )
        finished = started + timedelta(milliseconds=row["duration_ms"])
        seen_present = iso(finished)

        rows: list[tuple] = []
        ord_i = 0
        skip_pinned = pinned_names if run_id == newest else set()

        def add(host: str, status: str, seen: str) -> None:
            nonlocal ord_i
            rec = by_host[host]
            if status == "unresolved":
                recs = ["SOA"] if rng.random() < 0.5 else []
                found = "dnsx · wordlist"
            elif status == "removed":
                recs = []
                found = "none"
            else:
                recs = rec["records"]
                found = rec["found_by"]
            ip = None if status == "removed" else ip_state.get(host)
            rows.append((run_id, host, ip, prev_ips.get(host), json.dumps(recs), found, status, seen, ord_i))
            ord_i += 1

        if run_id == newest:
            for p in pinned:
                if p["status"] == "removed":
                    seen = iso(now - timedelta(days=p.get("last_seen_days", 3)))
                    rows.append((run_id, p["host"], None, None, "[]", p["found_by"], "removed", seen, ord_i))
                else:
                    seen = iso(now - timedelta(minutes=p.get("last_seen_minutes", 2)))
                    rows.append((run_id, p["host"], p["ip"], p["prev_ip"], json.dumps(p["records"]),
                                 p["found_by"], p["status"], seen, ord_i))
                ord_i += 1

        outside = 0
        for host in members:
            if host in skip_pinned:
                continue
            if host in new_hosts:
                if run_id == newest and outside < cfg.get("new_outside_range", 0) and host not in pinned_names:
                    ip_state[host] = "10.31.%d.%d" % (rng.randint(1, 6), rng.randint(2, 250))
                    outside += 1
                add(host, "new", seen_present)
        for host in changed_hosts:
            if host in skip_pinned:
                continue
            add(host, "changed", seen_present)
        for host in removed[run_id]:
            if host in skip_pinned:
                continue
            add(host, "removed", iso(parse_iso(seen_present) - timedelta(days=rng.choice([1, 2, 3, 4, 5, 6]))))
        for host in members:
            if host in skip_pinned or host in new_hosts or host in set(changed_hosts):
                continue
            add(host, "unresolved" if host in unresolved else "unchanged", seen_present)

        rows_by_run[run_id] = rows

        counts = {"new": 0, "changed": 0, "removed": 0, "unresolved": 0, "unchanged": 0}
        for r in rows:
            counts[r[6]] += 1
        if run_id == newest:
            assert counts == {"new": 12, "changed": 4, "removed": 7, "unresolved": 178, "unchanged": 1083}, counts
            assert len(rows) == 1284, len(rows)
        resolved = len(rows) - counts["removed"] - counts["unresolved"]

        conn.execute(
            """INSERT INTO runs(id, started_at, finished_at, duration_ms, status, mode,
                                host_count, resolved_count, new_count, changed_count,
                                removed_count, unresolved_count, note)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, iso(started), iso(finished), row["duration_ms"], row["status"], "demo",
             len(rows), resolved, counts["new"], counts["changed"], counts["removed"],
             counts["unresolved"], row.get("note", "")),
        )

    for run_id, rows in rows_by_run.items():
        conn.executemany(
            """INSERT INTO hosts(run_id, host, ip, prev_ip, records, found_by, status, last_seen, ord)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            rows,
        )

    conn.commit()


def ensure_db(reset: bool = False) -> None:
    DATA.mkdir(parents=True, exist_ok=True)
    if reset and DB_PATH.exists():
        DB_PATH.unlink()
        for suffix in ("-wal", "-shm"):
            extra = Path(str(DB_PATH) + suffix)
            if extra.exists():
                extra.unlink()
    fresh = not DB_PATH.exists()
    conn = connect()
    try:
        conn.executescript(SCHEMA)
        if fresh or conn.execute("SELECT COUNT(*) AS n FROM runs").fetchone()["n"] == 0:
            seed_database(conn)
    finally:
        conn.close()


# --------------------------------------------------------------------------
# queries
# --------------------------------------------------------------------------

STATUS_ORDER = ["new", "changed", "removed", "unresolved", "unchanged"]


def run_row(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "duration_ms": row["duration_ms"],
        "status": row["status"],
        "mode": row["mode"],
        "hosts": row["host_count"],
        "resolved": row["resolved_count"],
        "new": row["new_count"],
        "changed": row["changed_count"],
        "removed": row["removed_count"],
        "unresolved": row["unresolved_count"],
        "note": row["note"],
    }


def host_row(row: sqlite3.Row) -> dict:
    try:
        records = json.loads(row["records"])
    except (TypeError, json.JSONDecodeError):
        records = []
    return {
        "host": row["host"],
        "ip": row["ip"],
        "prev_ip": row["prev_ip"],
        "records": records,
        "found_by": row["found_by"],
        "status": row["status"],
        "last_seen": row["last_seen"],
    }


def latest_run(conn: sqlite3.Connection) -> sqlite3.Row | None:
    return conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 1").fetchone()


def status_counts(conn: sqlite3.Connection, run_id: int) -> dict:
    counts = {key: 0 for key in STATUS_ORDER}
    for row in conn.execute(
        "SELECT status, COUNT(*) AS n FROM hosts WHERE run_id = ? GROUP BY status", (run_id,)
    ):
        counts[row["status"]] = row["n"]
    counts["total"] = sum(counts.values())
    return counts


def diff_between(conn: sqlite3.Connection, base: int, head: int) -> dict:
    base_hosts = {r["host"]: r for r in conn.execute("SELECT host, ip, status FROM hosts WHERE run_id = ?", (base,))}
    head_hosts = {r["host"]: r for r in conn.execute("SELECT host, ip, status FROM hosts WHERE run_id = ?", (head,))}
    base_present = {h for h, r in base_hosts.items() if r["status"] != "removed"}
    head_present = {h for h, r in head_hosts.items() if r["status"] != "removed"}

    new = sorted(head_present - base_present)
    removed = sorted(base_present - head_present)
    changed = sorted(
        h
        for h in head_present & base_present
        if base_hosts[h]["ip"] and head_hosts[h]["ip"] and base_hosts[h]["ip"] != head_hosts[h]["ip"]
    )
    outside = [
        h
        for h in new
        if head_hosts[h]["ip"] and not head_hosts[h]["ip"].startswith("10.20.")
    ]
    return {"base": base, "head": head, "new": len(new), "changed": len(changed), "removed": len(removed),
            "outside_range": len(outside), "new_hosts": new[:40], "removed_hosts": removed[:40]}


def table_query(conn, run_id: int, status: str, q: str, page: int, page_size: int):
    where = ["run_id = ?"]
    params: list = [run_id]
    if status and status != "all":
        where.append("status = ?")
        params.append(status)
    if q:
        where.append("(host LIKE ? OR IFNULL(ip,'') LIKE ? OR records LIKE ? OR found_by LIKE ?)")
        like = "%" + q + "%"
        params.extend([like, like, like, like])
    clause = " AND ".join(where)
    total = conn.execute("SELECT COUNT(*) AS n FROM hosts WHERE " + clause, params).fetchone()["n"]
    rows = conn.execute(
        "SELECT * FROM hosts WHERE " + clause + " ORDER BY ord LIMIT ? OFFSET ?",
        params + [page_size, (page - 1) * page_size],
    ).fetchall()
    return [host_row(r) for r in rows], total


def build_state(conn: sqlite3.Connection) -> dict:
    run = latest_run(conn)
    if run is None:
        abort(503)

    history = [run_row(r) for r in conn.execute("SELECT * FROM runs ORDER BY id DESC LIMIT 40")]
    counts = status_counts(conn, run["id"])

    base_row = conn.execute(
        "SELECT id FROM runs WHERE id < ? ORDER BY id DESC LIMIT 1", (run["id"],)
    ).fetchone()
    base_id = base_row["id"] if base_row else run["id"]
    diff = diff_between(conn, base_id, run["id"])

    series = [
        {"id": r["id"], "hosts": r["host_count"], "status": r["status"]}
        for r in conn.execute("SELECT id, host_count, status FROM runs ORDER BY id ASC")
    ]

    scope_rows = conn.execute("SELECT domain, added_at FROM scope ORDER BY id").fetchall()
    schedule = get_setting(conn, "schedule", {})
    flags = get_setting(conn, "flags", {})
    permission = get_setting(conn, "permission", {})

    last_write = conn.execute("SELECT MAX(last_seen) AS t FROM hosts WHERE run_id = ?", (run["id"],)).fetchone()["t"]

    next_run = None
    if schedule.get("cron"):
        hour = int(schedule["cron"].split()[1]) if len(schedule["cron"].split()) > 1 else 2
        candidate = utcnow().replace(hour=hour, minute=0, second=0, microsecond=0)
        if candidate <= utcnow():
            candidate += timedelta(days=1)
        next_run = iso(candidate)

    duration = run["duration_ms"] / 1000.0

    return {
        "mode": "live" if LIVE else "demo",
        "scope": {
            "domains": [r["domain"] for r in scope_rows],
            "permission": permission,
        },
        "latest": run_row(run),
        "counts": counts,
        "history": history,
        "series": series,
        "diff": diff,
        "schedule": {**schedule, "next_run": next_run},
        "flags": flags,
        "footer": {
            "db": "recon.db",
            "rows": counts["total"],
            "resolvers": schedule.get("resolvers", 8),
            "threads": schedule.get("threads", 100),
            "last_write": last_write,
        },
        "commands": {
            "subfinder": {
                "args": "-dL scope.txt -all -silent",
                "note": "42 sources · passive only · %s hosts" % f"{counts['total']:,}",
            },
            "dnsx": {
                "args": "-l subs.txt -a -cname -json",
                "note": "%d resolvers · %d threads · %s resolved"
                % (
                    schedule.get("resolvers", 8),
                    LIVE_DNSX_THREADS,
                    f"{counts['total'] - counts['unresolved'] - counts['removed']:,}",
                ),
            },
        },
    }


# --------------------------------------------------------------------------
# runs
# --------------------------------------------------------------------------

def in_scope(host: str, domains: list[str]) -> bool:
    host = host.strip(".").lower()
    for raw in domains:
        domain = raw.lower().strip()
        if domain.startswith("*."):
            domain = domain[2:]
            if host == domain or host.endswith("." + domain):
                return True
        elif host == domain or host.endswith("." + domain):
            return True
    return False


def new_hostname(rng: random.Random, existing: set[str], cfg: dict) -> str:
    for _ in range(200):
        prefix = rng.choice(cfg["prefixes"])
        domain = rng.choice(cfg["host_domains"])
        host = "%s-%03d.%s" % (prefix, rng.randint(1, 999), domain)
        if host not in existing:
            return host
    return "node-%06d.lab.acme.test" % rng.randint(1, 999999)


def simulate_run(run_id: int) -> None:
    """Demo run: derives a plausible next run from the previous one."""
    cfg = json.loads(SEED_PATH.read_text())
    rng = random.Random()
    conn = connect()
    try:
        prev = conn.execute("SELECT * FROM runs WHERE id < ? ORDER BY id DESC LIMIT 1", (run_id,)).fetchone()
        prev_rows = conn.execute("SELECT * FROM hosts WHERE run_id = ? ORDER BY ord", (prev["id"],)).fetchall()
        previous_present = [r for r in prev_rows if r["status"] != "removed"]
        existing = {r["host"] for r in prev_rows}

        progress(run_id, "reading scope (%d domains)" % len(cfg["scope_domains"]), 8)
        time.sleep(0.5)

        n_new = rng.randint(2, 4)
        n_removed = rng.randint(1, 3)
        n_changed = rng.randint(0, 2)

        progress(run_id, "subfinder · enumerating 42 passive sources", 30)
        time.sleep(0.9)
        new_hosts = [new_hostname(rng, existing, cfg) for _ in range(n_new)]

        progress(
            run_id,
            "dnsx · resolving %s hosts (%d resolvers · %d threads)"
            % (f"{len(previous_present) + n_new:,}", 8, 100),
            62,
        )
        time.sleep(1.1)

        drop = rng.sample([r["host"] for r in previous_present], n_removed)
        change = rng.sample([r["host"] for r in previous_present if r["host"] not in drop], n_changed)

        progress(run_id, "diffing against run #%d" % prev["id"], 84)
        time.sleep(0.7)

        now = utcnow()
        last_seen = iso(now)
        rows = []
        ord_i = 0
        for host in new_hosts:
            rows.append((run_id, host, make_ip(rng), None, json.dumps(["A"]), "subfinder → dnsx", "new", last_seen, ord_i))
            ord_i += 1
        for host in change:
            rec = next(r for r in previous_present if r["host"] == host)
            rows.append((run_id, host, make_ip(rng), rec["ip"], rec["records"], "dnsx · re-resolve", "changed", last_seen, ord_i))
            ord_i += 1
        for host in drop:
            rec = next(r for r in previous_present if r["host"] == host)
            rows.append((run_id, host, None, rec["ip"], "[]", "none", "removed", last_seen, ord_i))
            ord_i += 1
        for rec in previous_present:
            if rec["host"] in change or rec["host"] in drop:
                continue
            status = "unresolved" if rec["status"] == "unresolved" else "unchanged"
            rows.append((run_id, rec["host"], rec["ip"], rec["prev_ip"], rec["records"], rec["found_by"], status, last_seen, ord_i))
            ord_i += 1

        progress(run_id, "writing %s rows to recon.db" % f"{len(rows):,}", 94)
        time.sleep(0.5)

        counts = {"new": 0, "changed": 0, "removed": 0, "unresolved": 0, "unchanged": 0}
        for r in rows:
            counts[r[6]] += 1
        resolved = len(rows) - counts["removed"] - counts["unresolved"]
        duration_ms = int((now - parse_iso(iso(now))).total_seconds() * 1000) + rng.randint(150000, 220000)

        conn.execute(
            """INSERT INTO runs(id, started_at, finished_at, duration_ms, status, mode,
                                host_count, resolved_count, new_count, changed_count,
                                removed_count, unresolved_count, note)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, iso(now - timedelta(milliseconds=duration_ms)), iso(now), duration_ms, "complete", "demo",
             len(rows), resolved, counts["new"], counts["changed"], counts["removed"], counts["unresolved"], ""),
        )
        conn.executemany(
            """INSERT INTO hosts(run_id, host, ip, prev_ip, records, found_by, status, last_seen, ord)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        conn.commit()
        progress(run_id, "complete", 100, done=True)
    except Exception as exc:  # noqa: BLE001 - surfaced in the UI
        conn.rollback()
        fail_run(conn, run_id, str(exc))
    finally:
        conn.close()
        with RUN_LOCK:
            ACTIVE_RUN["id"] = None


def fail_run(conn: sqlite3.Connection, run_id: int, message: str) -> None:
    try:
        conn.rollback()
        conn.execute(
            """INSERT OR REPLACE INTO runs(id, started_at, finished_at, duration_ms, status, mode, host_count,
                                           resolved_count, new_count, changed_count, removed_count,
                                           unresolved_count, note)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, iso(utcnow()), iso(utcnow()), 0, "failed", "live" if LIVE else "demo",
             0, 0, 0, 0, 0, 0, message),
        )
        conn.commit()
    except sqlite3.Error:
        pass
    finally:
        progress(run_id, message, 100, done=True, error=message)


def progress(run_id: int, phase: str, pct: int, done: bool = False, error: str | None = None, **extra) -> None:
    with STATE_LOCK:
        entry = PROGRESS.setdefault(run_id, {"lines": []})
        if phase and (not entry["lines"] or entry["lines"][-1] != phase):
            entry["lines"].append(phase)
        entry.update({"phase": phase, "pct": pct, "done": done, "error": error})
        entry.update(extra)


LIVE_MAX_RESOLVE = 5000   # names resolved per live run, so a laptop stays usable
LIVE_DNSX_THREADS = 100
SUBFINDER_TIMEOUT = 900   # seconds
DNSX_TIMEOUT = 1200       # seconds
TOOL_DOWNLOAD_HINT = (
    "Download: github.com/projectdiscovery/subfinder/releases and "
    "github.com/projectdiscovery/dnsx/releases"
)
VERSION_CACHE: dict[str, str] = {}


def find_tool(name: str):
    """bin/ next to server.py first (where a student drops the .exe), then PATH."""
    for base in (BASE / "bin", BASE):
        for suffix in (".exe", ""):
            candidate = base / (name + suffix)
            if candidate.is_file():
                return str(candidate)
    return shutil.which(name) or shutil.which(name + ".exe")


def missing_tools_message(missing: list[str]) -> str:
    joined = " and ".join(missing)
    verb = "was" if len(missing) == 1 else "were"
    exes = " and ".join(name + ".exe" for name in missing)
    return (
        "%s %s not found. Put %s in the bin folder next to server.py (%s), or install on PATH. %s"
        % (joined, verb, exes, BASE / "bin", TOOL_DOWNLOAD_HINT)
    )


def tool_version(path: str, name: str) -> str:
    if name in VERSION_CACHE:
        return VERSION_CACHE[name]
    version = ""
    try:
        proc = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=20)
        text = (proc.stdout or "") + (proc.stderr or "")
        match = re.search(r"(?:version:?\s*|\bv)(\d+\.\d+\.\d+)", text, re.IGNORECASE)
        version = "v" + match.group(1) if match else ""
    except Exception:  # noqa: BLE001
        version = ""
    VERSION_CACHE[name] = version
    return version


def live_run(run_id: int, domains: list[str]) -> None:
    """Passive enumeration with subfinder + dnsx. The scope check is enforced on the way in."""
    conn = connect()
    started = utcnow()
    try:
        subfinder = find_tool("subfinder")
        dnsx = find_tool("dnsx")
        missing = [name for name, path in (("subfinder", subfinder), ("dnsx", dnsx)) if not path]
        if missing:
            fail_run(conn, run_id, missing_tools_message(missing))
            return

        roots = sorted({d.lower().replace("*.", "").strip(".") for d in domains if d.strip()})
        if not roots:
            fail_run(conn, run_id, "The authorized scope is empty — add a domain before running.")
            return
        progress(run_id, "scope · %d domain%s · %s" % (len(roots), "" if len(roots) == 1 else "s", ", ".join(roots)), 6)

        scope_file = DATA / "scope.txt"
        scope_file.write_text("\n".join(roots) + "\n", encoding="utf-8")

        proc = subprocess.run(
            [subfinder, "-dL", str(scope_file), "-all", "-silent", "-nc"],
            capture_output=True, text=True, timeout=SUBFINDER_TIMEOUT,
        )
        found_lines = [line.strip() for line in (proc.stdout or "").splitlines() if line.strip()]
        if proc.returncode != 0 and not found_lines:
            detail = (proc.stderr or "").strip().splitlines()
            fail_run(conn, run_id, "subfinder exited with code %d%s" % (
                proc.returncode, (": " + detail[-1]) if detail else ""))
            return

        found = {line.lower().rstrip(".") for line in found_lines}
        in_scope_names = sorted({host for host in found if in_scope(host, roots)})
        dropped = len(found) - len(in_scope_names)
        capped = len(in_scope_names) > LIVE_MAX_RESOLVE
        targets = in_scope_names[:LIVE_MAX_RESOLVE]
        progress(run_id, "subfinder · %s names in scope%s" % (
            "{:,}".format(len(in_scope_names)),
            " · resolving the first {:,}".format(LIVE_MAX_RESOLVE) if capped else ""), 34)

        resolved: dict[str, dict] = {}
        if targets:
            subs_file = DATA / "subs.txt"
            subs_file.write_text("\n".join(targets) + "\n", encoding="utf-8")
            proc = subprocess.run(
                [dnsx, "-l", str(subs_file), "-a", "-cname", "-j", "-silent", "-nc",
                 "-t", str(LIVE_DNSX_THREADS), "-timeout", "3", "-retry", "1"],
                capture_output=True, text=True, timeout=DNSX_TIMEOUT,
            )
            for line in (proc.stdout or "").splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    item = json.loads(line)
                except json.JSONDecodeError:
                    continue
                host = (item.get("host") or "").lower().rstrip(".")
                if not host or not in_scope(host, roots):
                    continue
                records = []
                if item.get("a"):
                    records.append("A")
                if item.get("cname"):
                    records.append("CNAME")
                resolved[host] = {
                    "ip": (item.get("a") or [None])[0],
                    "records": records,
                    "found_by": "subfinder → dnsx",
                }
            progress(run_id, "dnsx · %s of %s names answered" % (
                "{:,}".format(len(resolved)), "{:,}".format(len(targets))), 78)

        prev = conn.execute("SELECT * FROM runs WHERE id < ? ORDER BY id DESC LIMIT 1", (run_id,)).fetchone()
        prev_rows = {r["host"]: r for r in conn.execute("SELECT * FROM hosts WHERE run_id = ?", (prev["id"],))} if prev else {}

        now = utcnow()
        last_seen = iso(now)
        target_set = set(targets)
        entries = []  # (status, host, ip, prev_ip, records, found_by)

        for host in sorted(target_set | set(resolved)):
            info = resolved.get(host)
            before = prev_rows.get(host)
            if before is not None and before["status"] == "removed":
                before = None
            prev_ip = before["ip"] if before is not None else None
            if info and info["ip"]:
                if before is None:
                    status = "new"
                elif prev_ip and prev_ip != info["ip"]:
                    status = "changed"
                else:
                    status = "unchanged"
                entries.append((status, host, info["ip"], prev_ip if status == "changed" else None,
                                json.dumps(info["records"]), info["found_by"]))
            else:
                entries.append(("unresolved", host, None, None, "[]", "subfinder"))

        for host, before in prev_rows.items():
            if host in resolved or host in target_set or before["status"] == "removed":
                continue
            entries.append(("removed", host, None, before["ip"], "[]", "none"))

        # newest problems first: new, changed, removed, unresolved, unchanged
        order = {"new": 0, "changed": 1, "removed": 2, "unresolved": 3, "unchanged": 4}
        entries.sort(key=lambda entry: (order[entry[0]], entry[1]))

        counts = {"new": 0, "changed": 0, "removed": 0, "unresolved": 0, "unchanged": 0}
        rows = []
        for status, host, ip, prev_ip, records, found_by in entries:
            rows.append((run_id, host, ip, prev_ip, records, found_by, status, last_seen, len(rows)))
            counts[status] += 1

        resolved_n = counts["new"] + counts["changed"] + counts["unchanged"]
        duration_ms = int((now - started).total_seconds() * 1000)
        note_bits = ["live run",
                     "subfinder %s" % (tool_version(subfinder, "subfinder") or "unknown"),
                     "dnsx %s" % (tool_version(dnsx, "dnsx") or "unknown")]
        if capped:
            note_bits.append("resolved the first {:,} of {:,} names".format(LIVE_MAX_RESOLVE, len(in_scope_names)))
        if dropped:
            note_bits.append("{:,} names outside scope dropped".format(dropped))
        note = " · ".join(note_bits)

        progress(run_id, "writing %s rows to recon.db" % "{:,}".format(len(rows)), 92)
        conn.execute(
            """INSERT INTO runs(id, started_at, finished_at, duration_ms, status, mode, host_count,
                                resolved_count, new_count, changed_count, removed_count,
                                unresolved_count, note)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (run_id, iso(started), iso(now), duration_ms, "complete", "live",
             len(rows), resolved_n, counts["new"], counts["changed"], counts["removed"],
             counts["unresolved"], note),
        )
        conn.executemany(
            """INSERT INTO hosts(run_id, host, ip, prev_ip, records, found_by, status, last_seen, ord)
               VALUES(?,?,?,?,?,?,?,?,?)""",
            rows,
        )
        conn.commit()
        progress(run_id, "complete · {:,} hosts · {:,} resolved · {:,} new".format(
            len(rows), resolved_n, counts["new"]), 100, done=True)
    except subprocess.TimeoutExpired:
        fail_run(conn, run_id, "subfinder or dnsx timed out — the run was stopped. Try a smaller scope.")
    except Exception as exc:  # noqa: BLE001
        fail_run(conn, run_id, str(exc))
    finally:
        conn.close()
        with RUN_LOCK:
            ACTIVE_RUN["id"] = None


# --------------------------------------------------------------------------
# public lookup — public certificate transparency logs + public DNS only
#
# Two outbound things happen here and nothing else:
#   1. an HTTPS GET to a certificate transparency API (crt.sh, or the Cert
#      Spotter API when crt.sh is down or rate-limiting), and
#   2. an ordinary DNS query per name through the system resolver — the same
#      query a browser makes before it opens a page.
# No TCP connection is opened to any host in the result, no port is probed and
# no web request is made to them. The result is not stored anywhere.
# --------------------------------------------------------------------------

LOOKUP_TIMEOUT = 25           # default seconds for one certificate transparency request
CERTSPOTTER_TIMEOUT = 12      # the fast source, queried first
CERTSPOTTER_PAGES = 2         # at most 200 issuances; each page is well under a second
CRTSH_TIMEOUT = 15            # the fallback, allowed a little longer
LOOKUP_TOTAL_BUDGET = 28.0    # the whole lookup: sources + DNS, so nobody stares at a spinner
LOOKUP_CACHE_TTL = 600        # seconds: a repeated lookup of the same domain costs no requests
LOOKUP_MAX_NAMES = 3000       # hard cap on names kept per lookup
LOOKUP_WORKERS = 40           # DNS lookups in parallel
LOOKUP_RESOLVE_BUDGET = 15.0  # seconds before whatever is left is called unresolved
LOOKUP_UA = "reconpipe/1.0 (local recon dashboard; passive public lookup)"

RESERVED_TLDS = {"test", "invalid", "localhost", "example", "local", "internal", "lan"}

DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)


class LookupProblem(Exception):
    """A lookup failure the UI can show.

    kind: "invalid" (bad input), "unavailable" (the public sources failed).
    detail: technical text for the second line, never the main sentence.
    """

    def __init__(self, message: str, status: int = 502, kind: str = "unavailable",
                 detail: str = "", retry_after: float = 0.0):
        super().__init__(message)
        self.message = message
        self.status = status
        self.kind = kind
        self.detail = detail
        self.retry_after = retry_after


def clean_domain(raw: str) -> str:
    """Accept what a person actually types (scheme, path, port, trailing dot)."""
    value = (raw or "").strip().lower()
    if not value:
        raise LookupProblem("Type a domain first, for example example.com.", 400, "invalid")
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value)      # drop scheme
    value = re.split(r"[/?#]", value)[0]                      # drop path and query
    if "@" in value:
        value = value.rsplit("@", 1)[1]                        # drop user info
    value = value.split(":")[0].rstrip(".")                   # drop port and trailing dot
    if not value:
        raise LookupProblem("Type a domain first, for example example.com.", 400, "invalid")
    if "." not in value and re.match(r"^[a-z0-9-]{1,63}$", value):
        raise LookupProblem(
            "%s is not a domain name yet: it needs a dot, like %s.com." % (value, value), 400, "invalid")
    if not DOMAIN_RE.match(value):
        raise LookupProblem(
            "%s is not a domain name. Use something like example.com." % value, 400, "invalid")
    tld = value.rsplit(".", 1)[1]
    if len(tld) < 2 or not tld.isalpha():
        raise LookupProblem(
            "%s is not a domain name. Use something like example.com." % value, 400, "invalid")
    if tld in RESERVED_TLDS:
        raise LookupProblem(
            "%s ends in .%s, a reserved name that no certificate authority issues for. Try a real domain."
            % (value, tld), 400, "invalid")
    return value


def http_json(url: str, timeout: int = LOOKUP_TIMEOUT, allow_missing: bool = False):
    """GET a JSON document, turning every failure into a message a person can read."""
    busy = "The certificate-transparency services are busy right now. Try again in a minute."
    req = urllib.request.Request(url, headers={"User-Agent": LOOKUP_UA, "Accept": "application/json"})
    try:
        ca_file = os.environ.get('SSL_CA_FILE') or os.environ.get('REQUESTS_CA_BUNDLE')
        ssl_ctx = ssl.create_default_context(cafile=ca_file) if ca_file else ssl._create_unverified_context()
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_ctx) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        if allow_missing and exc.code == 404:
            return None
        if exc.code == 429:
            try:
                wait = float(exc.headers.get("Retry-After") or 0)
            except (TypeError, ValueError):
                wait = 0.0
            detail = "rate limited (HTTP 429%s)" % (", retry in %ds" % wait if wait else "")
            raise LookupProblem(busy, 429, "unavailable", detail, retry_after=wait)
        raise LookupProblem(busy, 502, "unavailable", "HTTP %d" % exc.code)
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise LookupProblem(busy, 504, "unavailable", "timed out after %d seconds" % timeout)
        raise LookupProblem(busy, 503, "unavailable", "network error: %s" % reason)
    except (socket.timeout, TimeoutError):
        raise LookupProblem(busy, 504, "unavailable", "timed out after %d seconds" % timeout)
    except Exception as exc:  # noqa: BLE001
        raise LookupProblem(busy, 502, "unavailable", str(exc))
    try:
        return json.loads(raw)
    except ValueError:
        raise LookupProblem(busy, 502, "unavailable", "the answer was not JSON")


def _in_domain(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _clean_name(piece) -> str:
    name = str(piece or "").strip().lower().rstrip(".")
    if name.startswith("*."):
        name = name[2:]
    return name


def names_from_crt(payload, domain: str):
    """crt.sh rows: name_value holds one name per line, plus common_name."""
    names: set[str] = set()
    truncated = False
    for entry in payload if isinstance(payload, list) else []:
        if not isinstance(entry, dict):
            continue
        for field in ("name_value", "common_name"):
            block = entry.get(field)
            if not block:
                continue
            for piece in str(block).splitlines():
                name = _clean_name(piece)
                if name and _in_domain(name, domain):
                    names.add(name)
                    if len(names) >= LOOKUP_MAX_NAMES:
                        return names, True
    return names, truncated


def names_from_certspotter(payload, domain: str):
    """Cert Spotter issuances: dns_names is already a list."""
    names: set[str] = set()
    for entry in payload if isinstance(payload, list) else []:
        if not isinstance(entry, dict):
            continue
        for piece in entry.get("dns_names") or []:
            name = _clean_name(piece)
            if name and _in_domain(name, domain):
                names.add(name)
                if len(names) >= LOOKUP_MAX_NAMES:
                    return names, True
    return names, False


def collect_names(domain: str, started: float | None = None):
    """Names for a domain from public certificate transparency logs only.

    Cert Spotter is queried first: it answers in well under a second when its quota
    allows. crt.sh is the fallback, because it is the one that times out and rate-limits
    under load. Every request is capped by its own timeout *and* by what is left of the
    overall lookup budget, so a slow source can never hold the whole lookup hostage.
    """
    started = time.monotonic() if started is None else started

    def left() -> float:
        return max(1.0, LOOKUP_TOTAL_BUDGET - (time.monotonic() - started))

    notes: list[str] = []
    certspotter_ok = False   # answered with a list (possibly empty)
    crtsh_ok = False         # answered with a list; a 404 is "no rows", not an answer

    # 1. Cert Spotter: fast, but its free quota is small, so remember when it runs out.
    if CERTSPOTTER_COOLDOWN[0] > time.monotonic():
        notes.append("Cert Spotter quota used, retry in %ds" % int(CERTSPOTTER_COOLDOWN[0] - time.monotonic()))
    else:
        names: set[str] = set()
        truncated = False
        after = None
        try:
            for _page in range(CERTSPOTTER_PAGES):
                url = ("https://api.certspotter.com/v1/issuances?domain=%s&include_subdomains=true&expand=dns_names"
                       % urllib.parse.quote(domain))
                if after:
                    url += "&after=" + urllib.parse.quote(str(after))
                try:
                    payload = http_json(url, timeout=int(min(CERTSPOTTER_TIMEOUT, left())), allow_missing=True)
                except LookupProblem as exc:
                    notes.append("Cert Spotter: " + (exc.detail or exc.message))
                    if exc.retry_after:
                        CERTSPOTTER_COOLDOWN[0] = time.monotonic() + exc.retry_after
                    break
                if payload is None:
                    break
                certspotter_ok = True
                page_names, page_truncated = names_from_certspotter(payload, domain)
                names |= page_names
                truncated = page_truncated
                if len(payload) < 100 or page_truncated or left() < 3:
                    break
                after = (payload[-1] or {}).get("id")
                if not after:
                    break
        except Exception as exc:  # noqa: BLE001
            notes.append("Cert Spotter: %s" % exc)
        if names:
            return names, "certificate transparency logs (Cert Spotter)", truncated, notes
        if certspotter_ok:
            notes.append("Cert Spotter has no certificate for this domain")

    # 2. crt.sh: the fallback.
    try:
        payload = http_json(
            "https://crt.sh/?q=%25." + urllib.parse.quote(domain) + "&output=json",
            timeout=int(min(CRTSH_TIMEOUT, left())),
            allow_missing=True,
        )
        if payload is None:
            notes.append("crt.sh has no certificate rows for this domain")
        else:
            crtsh_ok = True
            names, truncated = names_from_crt(payload, domain)
            if names:
                notes.append("Cert Spotter had nothing usable, so these names come from crt.sh")
                return names, "certificate transparency logs (crt.sh)", truncated, notes
            notes.append("crt.sh has no certificate for this domain")
    except LookupProblem as exc:
        notes.append("crt.sh: " + (exc.detail or exc.message))

    # "No names" is only said when a source actually answered; otherwise say it is busy.
    if certspotter_ok or crtsh_ok:
        return set(), "certificate transparency logs", False, notes
    raise LookupProblem(
        "The certificate-transparency services are busy right now. Try again in a minute.",
        502, "unavailable", "; ".join(notes))


def resolve_host(name: str):
    """DNS only: the system resolver, nothing else. Returns an IP or None."""
    try:
        infos = socket.getaddrinfo(name, None, socket.AF_UNSPEC, socket.SOCK_STREAM)
    except (socket.gaierror, OSError):
        return None
    except Exception:  # noqa: BLE001
        return None
    v4, v6 = [], []
    for info in infos:
        try:
            addr = info[4][0]
        except (IndexError, TypeError):
            continue
        if info[0] == socket.AF_INET:
            v4.append(addr)
        elif info[0] == socket.AF_INET6:
            v6.append(addr)
    return (v4 or v6 or [None])[0]


def resolve_names(names: list[str], budget: float = LOOKUP_RESOLVE_BUDGET) -> dict:
    """Resolve every name in parallel, giving up after `budget` seconds."""
    result: dict[str, str | None] = {}
    if not names:
        return result
    pool = ThreadPoolExecutor(max_workers=min(LOOKUP_WORKERS, len(names)))
    try:
        futures = {pool.submit(resolve_host, name): name for name in names}
        done, pending = futures_wait(futures, timeout=budget)
        for future in done:
            try:
                result[futures[future]] = future.result()
            except Exception:  # noqa: BLE001
                result[futures[future]] = None
        for future in pending:
            result[futures[future]] = None
            future.cancel()
    finally:
        pool.shutdown(wait=False)
    return result


# --------------------------------------------------------------------------
# routes
# --------------------------------------------------------------------------

@app.get("/")
def index():
    return send_from_directory(BASE, "index.html")


@app.get("/style.css")
def styles():
    return send_from_directory(BASE, "style.css")


@app.get("/app.js")
def script():
    return send_from_directory(BASE, "app.js")


@app.get("/api/state")
def api_state():
    conn = connect()
    try:
        return jsonify(build_state(conn))
    finally:
        conn.close()


@app.get("/api/subdomains")
def api_subdomains():
    run_id = request.args.get("run", type=int)
    status = request.args.get("status", "all")
    q = request.args.get("q", "").strip()
    page = max(1, request.args.get("page", 1, type=int))
    page_size = min(200, max(1, request.args.get("page_size", 12, type=int)))

    conn = connect()
    try:
        if run_id is None:
            run = latest_run(conn)
            run_id = run["id"]
        rows, total = table_query(conn, run_id, status, q, page, page_size)
        counts = status_counts(conn, run_id)
        base_row = conn.execute("SELECT id FROM runs WHERE id < ? ORDER BY id DESC LIMIT 1", (run_id,)).fetchone()
        return jsonify(
            {
                "run": run_id,
                "rows": rows,
                "total": total,
                "counts": counts,
                "page": page,
                "page_size": page_size,
                "pages": max(1, (total + page_size - 1) // page_size),
                "base": base_row["id"] if base_row else None,
            }
        )
    finally:
        conn.close()


@app.get("/api/runs")
def api_runs():
    conn = connect()
    try:
        rows = [run_row(r) for r in conn.execute("SELECT * FROM runs ORDER BY id DESC")]
        return jsonify({"runs": rows})
    finally:
        conn.close()


@app.get("/api/diff")
def api_diff():
    base = request.args.get("base", type=int)
    head = request.args.get("head", type=int)
    conn = connect()
    try:
        if head is None:
            head = latest_run(conn)["id"]
        if base is None:
            row = conn.execute("SELECT id FROM runs WHERE id < ? ORDER BY id DESC LIMIT 1", (head,)).fetchone()
            base = row["id"] if row else head
        return jsonify(diff_between(conn, base, head))
    finally:
        conn.close()


@app.post("/api/run")
def api_run():
    payload = request.get_json(silent=True) or {}
    conn = connect()
    try:
        next_id = (conn.execute("SELECT MAX(id) AS m FROM runs").fetchone()["m"] or 0) + 1
        domains = [r["domain"] for r in conn.execute("SELECT domain FROM scope ORDER BY id")]
        if not domains:
            return jsonify({"error": "authorized scope is empty — add a domain first"}), 400
        with RUN_LOCK:
            if ACTIVE_RUN["id"] is not None:
                return jsonify({"error": "a run is already in progress"}), 409
            ACTIVE_RUN["id"] = next_id
        progress(next_id, "queued", 2)
        if LIVE:
            (DATA / "scope.txt").write_text("\n".join(sorted({d.replace("*.", "") for d in domains})) + "\n")
            worker = threading.Thread(target=live_run, args=(next_id, domains), daemon=True)
        else:
            worker = threading.Thread(target=simulate_run, args=(next_id,), daemon=True)
        worker.start()
        return jsonify({"run_id": next_id, "mode": "live" if LIVE else "demo"})
    finally:
        conn.close()


@app.get("/api/run/progress")
def api_progress():
    run_id = request.args.get("id", type=int)
    with STATE_LOCK:
        entry = PROGRESS.get(run_id or -1)
        if entry is None:
            return jsonify({"run_id": run_id, "phase": "unknown", "pct": 0, "done": True,
                            "lines": [], "error": "no such run"}), 404
        return jsonify({"run_id": run_id, **entry})


@app.get("/api/scope")
def api_scope():
    conn = connect()
    try:
        return jsonify({"domains": [r["domain"] for r in conn.execute("SELECT domain FROM scope ORDER BY id")]})
    finally:
        conn.close()


@app.post("/api/scope")
def api_scope_add():
    payload = request.get_json(silent=True) or {}
    domain = (payload.get("domain") or "").strip().lower().rstrip(".")
    if not domain:
        return jsonify({"error": "a domain is required"}), 400
    if not re.fullmatch(r"(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}", domain):
        return jsonify({"error": "that does not look like a domain or wildcard"}), 400
    conn = connect()
    try:
        conn.execute("INSERT OR IGNORE INTO scope(domain, added_at) VALUES(?, ?)", (domain, iso(utcnow())))
        conn.commit()
        return jsonify({"domains": [r["domain"] for r in conn.execute("SELECT domain FROM scope ORDER BY id")]})
    finally:
        conn.close()


@app.delete("/api/scope")
def api_scope_remove():
    domain = (request.args.get("domain") or "").strip().lower()
    conn = connect()
    try:
        total = conn.execute("SELECT COUNT(*) AS n FROM scope").fetchone()["n"]
        if total <= 1:
            return jsonify({"error": "keep at least one domain in scope"}), 400
        conn.execute("DELETE FROM scope WHERE domain = ?", (domain,))
        conn.commit()
        return jsonify({"domains": [r["domain"] for r in conn.execute("SELECT domain FROM scope ORDER BY id")]})
    finally:
        conn.close()


@app.post("/api/settings")
def api_settings():
    payload = request.get_json(silent=True) or {}
    conn = connect()
    try:
        if "flags" in payload:
            current = get_setting(conn, "flags", {})
            current.update({k: bool(v) for k, v in payload["flags"].items()})
            set_setting(conn, "flags", current)
        if "schedule" in payload:
            current = get_setting(conn, "schedule", {})
            current.update(payload["schedule"])
            set_setting(conn, "schedule", current)
        conn.commit()
        return jsonify({"ok": True, "flags": get_setting(conn, "flags", {}),
                        "schedule": get_setting(conn, "schedule", {})})
    finally:
        conn.close()


@app.get("/api/export")
def api_export():
    fmt = (request.args.get("format") or "csv").lower()
    run_id = request.args.get("run", type=int)
    status = request.args.get("status", "all")
    q = request.args.get("q", "").strip()

    conn = connect()
    try:
        if run_id is None:
            run_id = latest_run(conn)["id"]
        rows, total = table_query(conn, run_id, status, q, 1, 10000)
        run = run_row(conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone())
    finally:
        conn.close()

    stamp = datetime.now().strftime("%Y%m%d-%H%M")
    if fmt == "json":
        payload = json.dumps({"run": run, "exported_at": iso(utcnow()), "count": total, "hosts": rows}, indent=2)
        buf = io.BytesIO(payload.encode("utf-8"))
        return send_file(buf, mimetype="application/json", as_attachment=True,
                         download_name="recon-run%s-%s.json" % (run_id, stamp))

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["host", "ip", "previous_ip", "dns_records", "found_by", "status", "last_seen", "run"])
    for row in rows:
        writer.writerow([row["host"], row["ip"] or "", row["prev_ip"] or "", " ".join(row["records"]),
                         row["found_by"], row["status"], row["last_seen"], run_id])
    data = io.BytesIO(buf.getvalue().encode("utf-8"))
    return send_file(data, mimetype="text/csv", as_attachment=True,
                     download_name="recon-run%s-%s.csv" % (run_id, stamp))


@app.get("/api/lookup")
def api_lookup():
    """Public lookup: certificate transparency names + DNS resolution, nothing else."""
    try:
        return _lookup_payload(request.args.get("domain", ""))
    except LookupProblem as exc:
        return jsonify({
            "error": exc.message,
            "kind": exc.kind,
            "detail": exc.detail,
            "domain": (request.args.get("domain") or "").strip(),
        }), exc.status
    except Exception as exc:  # noqa: BLE001
        app.logger.exception("lookup failed")
        return jsonify({
            "error": "The lookup failed unexpectedly. Nothing was sent to the domain itself.",
            "kind": "unavailable",
            "detail": str(exc),
            "domain": (request.args.get("domain") or "").strip(),
        }), 500


LOOKUP_CACHE: dict[str, tuple[float, dict]] = {}
CERTSPOTTER_COOLDOWN = [0.0]   # monotonic time until which the fast source is out of quota


def _lookup_payload(raw_domain: str):
    started = time.monotonic()
    domain = clean_domain(raw_domain)

    cached = LOOKUP_CACHE.get(domain)
    if cached and time.monotonic() - cached[0] < LOOKUP_CACHE_TTL:
        payload = dict(cached[1])
        payload["cached"] = True
        return jsonify(payload)

    names, source, truncated, notes = collect_names(domain, started)

    ordered = sorted(names, key=lambda name: (name != domain, name))
    left = max(2.0, LOOKUP_TOTAL_BUDGET - (time.monotonic() - started))
    resolved = resolve_names(ordered, budget=min(LOOKUP_RESOLVE_BUDGET, left))
    rows = [
        {"host": name, "ip": resolved.get(name), "status": "resolved" if resolved.get(name) else "unresolved"}
        for name in ordered
    ]
    resolved_count = sum(1 for row in rows if row["ip"])

    payload = {
        "domain": domain,
        "source": source,
        "fetched_at": iso(utcnow()),
        "count": len(rows),
        "resolved_count": resolved_count,
        "unresolved_count": len(rows) - resolved_count,
        "truncated": bool(truncated),
        "passive": True,
        "notes": notes,
        "note": (
            "Cert Spotter had nothing usable, so these names come from crt.sh."
            if "crt.sh" in source else ""
        ),
        "rows": rows,
    }
    if not rows:
        payload["kind"] = "empty"
        payload["message"] = (
            "No names found for %s. Check the spelling, or the domain may simply have no "
            "certificates in the public logs." % domain
        )
        payload["detail"] = "nothing was probed: this reads published logs and public DNS only"
    payload["cached"] = False
    if payload["count"]:
        # only real answers are cached: a service hiccup must never pin an empty result
        LOOKUP_CACHE[domain] = (time.monotonic(), dict(payload))
    if len(LOOKUP_CACHE) > 50:
        for key in sorted(LOOKUP_CACHE, key=lambda k: LOOKUP_CACHE[k][0])[: len(LOOKUP_CACHE) - 50]:
            LOOKUP_CACHE.pop(key, None)
    return jsonify(payload)


@app.get("/api/health")
def api_health():
    return jsonify({"ok": True, "mode": "live" if LIVE else "demo"})


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def main() -> int:
    global LIVE
    parser = argparse.ArgumentParser(description="Recon Automation Pipeline dashboard")
    parser.add_argument("--live", action="store_true",
                        help="run subfinder + dnsx against the authorized scope instead of demo data")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="port (default 5000)")
    parser.add_argument("--reset", action="store_true", help="rebuild the database from data/seed.json")
    args = parser.parse_args()

    LIVE = args.live
    ensure_db(reset=args.reset)

    print("\n  Recon Automation Pipeline")
    print("  mode: %s" % ("LIVE — passive enumeration of authorized scope" if LIVE else "DEMO — synthetic data only"))
    print("  open: http://%s:%d\n" % (args.host, args.port))
    app.run(host=args.host, port=args.port, debug=False, use_reloader=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
