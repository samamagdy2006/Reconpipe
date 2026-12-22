# Reconpipe: Passive Subdomain Reconnaissance & Attack Surface Management

Reconpipe is a local, single-user web dashboard built with Python, Flask, SQLite, and vanilla JavaScript for managing a passive subdomain reconnaissance and Attack Surface Management (ASM) workflow around `subfinder` and `dnsx`. Rather than acting as an active scanner or exploitation suite, it serves as an operational control plane over passive enumeration—enforcing an authorized domain and wildcard scope, recording full run snapshots, comparing changes across runs, and keeping every dashboard metric tied to a single database source of truth.

## Core Goals and Practical Value

Modern attack surfaces shift constantly as teams deploy temporary environments, spin up cloud endpoints, or retire legacy hosts. Reconpipe is designed to turn raw reconnaissance output into repeatable, auditable state tracking without introducing intrusive traffic.

- **Scope discipline first:** Domains and wildcards (such as `*.lab.acme.test`) are validated with regex and enforced before storage so out-of-scope hosts are dropped rather than polluting inventory.
- **Passive-only safety:** Enumeration relies on `subfinder` and `dnsx` on `PATH` in live mode, with no brute force, fuzzing, exploitation, or active host scanning.
- **Single source of truth:** Counts, sparklines, tables, diffs, and exports are derived from SQLite rather than hard-coded markup, preventing drift between panels.
- **Actionable change detection:** Full per-run snapshots categorize hosts as `new`, `changed`, `removed`, `unresolved`, or `unchanged`, including flagging new hosts that resolve outside an expected lab IP range (`10.20.x.x`).
- **Safe demos and reproducibility:** A default `demo` mode runs offline on synthetic `.test` hostnames and `10.20.x.x` addresses, while `--reset` restores seeded state for walkthroughs or testing.

## Architecture and Data Model

The backend lives in a single `server.py` file that serves `index.html`, `style.css`, and `app.js` from the same folder (no static folder, templates, or build step), exposes JSON/CSV endpoints under `/api/`, and manages `data/recon.db` via Python's standard-library `sqlite3` with `flask` as its sole dependency. Background runs execute in a separate thread with progress polling every 450ms (`queued` 2%, `reading scope` 8%, `subfinder` 30%, `dnsx` 62%, `diff` 84%, `write` 94%, `complete` 100%), single-run concurrency locking (`409` if active, `400` if scope empty), and graceful `failed` recording when tools are missing or time out.

| Table | Purpose | Key Details |
| :--- | :--- | :--- |
| `runs` | Run metadata & totals | Tracks timing, `duration_ms`, `mode`, `status` (`complete`/`partial`/`failed`/`running`), `note`, and host/status counts |
| `hosts` | Full per-run snapshots | Stores `run_id` (FK cascade), `host`, `ip`, `prev_ip`, JSON `records`, `found_by`, `status`, `last_seen`, `ord`; `UNIQUE (run_id, host)` |
| `scope` | Authorized targets | Unique lower-cased domains and wildcards with `added_at`; refuses deleting last domain |
| `settings` | Persisted configuration | JSON values for `schedule`, `flags`, and `permission` |

## API & Commands

Static routes serve `/`, `/style.css`, and `/app.js`; API endpoints cover `/api/state`, `/api/subdomains` (server-side filter/search/paging, default 12 rows/page, max 200), `/api/runs`, `/api/diff`, `/api/run`, `/api/run/progress`, `/api/scope` (GET/POST/DELETE), `/api/settings`, `/api/export` (CSV/JSON up to 10,000 rows), and `/api/health`.

- **Startup:** `pip install -r requirements.txt`; `python server.py` (demo on `127.0.0.1:5000`, requires `data/seed.json` or raises `FileNotFoundError`); `python server.py --live`; `python server.py --reset`; supports `--host` and `--port`.
- **Pipeline commands:** `subfinder -dL data/scope.txt -all -silent` (docs note `-o subs.txt`) followed by `dnsx -l data/subs.txt -a -cname -rdns -json -silent` (docs note `-wd words.txt`, resolvers, threads).

## Workflow, UI, and Honest Boundaries

The single-page interface pairs a 56px fixed icon rail, 60px top bar, and two-column layout with **Blush** (light) and **Rose** (dark) themes persisted in `localStorage["reconpipe-theme"]`, server-side debounced search (180ms, `/` shortcut, `<mark>` highlight), `Escape` to close modals/export menu, state-grouped attack-surface grid, three modals, and CSV/JSON export.

Equally important for GitHub documentation and technical reviews is what the build explicitly scopes out: the `brute force - 5,000` toggle is display-only, the other flag toggles and cron schedule edits persist in settings without altering pipeline execution or installing system `crontab` entries, and permission/log-size notes reflect seeded display metadata.
