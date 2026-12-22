# Reconpipe — Recon Automation Pipeline

A local Flask + SQLite dashboard for subdomain reconnaissance and Attack Surface Management (ASM). It manages an authorized scope, displays an attack-surface grid, tracks subdomain inventory with diffs between runs, keeps run history, provides schedule settings, and supports CSV/JSON exports.

## Overview & Modes

| Mode | What it does | Data |
| :--- | :--- | :--- |
| **Live (`--live`)** | Passive enumeration of authorized scope domains using `subfinder` and `dnsx`, stored in SQLite with run history and diffing. | Real passive recon output (`A`, `CNAME`, `PTR`) |
| **Demo (default)** | Seeded synthetic data for UI preview and diff testing without external tools. | `.test` hostnames, `10.20.x.x` addresses |

## Quick Start

```bash
pip install -r requirements.txt
python server.py --live
How the Pipeline Works
​Every run moves through scope -> subfinder -> dnsx -> diff -> write and updates SQLite.
​Dashboard chips, the attack-surface grid, the diff bar, run history, and exports are computed from the database so counts stay consistent.
​Run diffs classify hosts into New, Changed, Removed, Unchanged, and Unresolved.
​Search, status filters, pagination, diff selection, scope edits, schedule settings, and exports run against the local API.
​Live Mode & Safety Notes
​Requires subfinder and dnsx (ProjectDiscovery) on PATH, or placed locally in bin/ on Windows. If missing, the run is recorded as failed with a clear UI message instead of crashing.
​Runs passive enumeration only (subfinder -dL scope.txt -all -silent, then dnsx -l subs.txt -a -cname -rdns -json).
​Every hostname is checked against the authorized scope before storing; out-of-scope entries are dropped.
​No brute force, fuzzing, exploitation, or active host scanning.
​Project Structure
​index.html — dashboard layout and views
​style.css — dark UI styling (#0B0D10 page, #14181D panels, 1px borders, #4FD1C5 accent)
​app.js — API client, filters, attack-surface grid, diff selector, progress panel, and exports
​server.py — Flask + SQLite backend for runs, hosts, scope, settings, exports, and execution
## API Endpoints

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/state` | Scope, latest run, counts, history, series, diff, schedule, and footer |
| `GET` | `/api/subdomains?run=&status=&q=&page=` | Paginated rows and counts for a run |
| `GET` | `/api/runs` | Run history |
| `GET` | `/api/diff?base=&head=` | Diff between two runs |
| `POST` | `/api/run` | Trigger a demo or live run |
| `GET` | `/api/run/progress?id=` | Phase status and progress percentage |
| `GET/POST/DELETE` | `/api/scope` | Manage authorized scope |
| `POST` | `/api/settings` | Update flags and schedule line |
| `GET` | `/api/export?format=csv\|json` | Export current view |
​data/seed.json — optional local seed data
​data/recon.db — local SQLite database (created automatically or rebuilt with --reset)
​requirements.txt — Python dependencies (flask)
