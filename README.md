# Reconpipe — Recon Automation Pipeline (working dashboard)

A local dashboard for a subdomain recon pipeline: authorized scope, an attack-surface
view, a subdomain inventory with diff, run history, a schedule panel and exports.
It is the working version of the graphite/teal concept mockup, not a static image.

Two modes:

| Mode | What it does | Data |
| --- | --- | --- |
| **Demo** (default) | Everything works on seeded synthetic data. No network calls, no external tools. **Run recon** simulates a run, writes it to the database, and the history, diff, attack surface and table update for real. | `.test` hostnames, `10.20.x.x` addresses |
| **Live** (`--live`) | Passive enumeration of the domains in your authorized scope with `subfinder` and `dnsx` from PATH. Results are stored the same way. | whatever those tools return |

## Run it

```bash
pip install -r requirements.txt
python server.py
```

Then open **http://127.0.0.1:5000**. That is demo mode: it seeds `data/recon.db` on the
first run and everything is clickable.

```bash
python server.py --live     # opt-in: subfinder + dnsx, authorized scope only
python server.py --reset    # rebuild the database from data/seed.json
python server.py --port 8000
```

## Demo mode in detail

- 12 runs of history (runs #31–#42), the latest with 1,284 rows: 12 new, 4 changed,
  7 removed, 178 unresolved, 1,083 unchanged.
- Every number in the UI is computed from the database, so the chips, the attack-surface
  grid, the diff bar, the history and the exports always agree with each other.
- **Run recon** walks through the phases (scope → subfinder → dnsx → diff → write),
  inserts a new run, and the dashboard refreshes. It takes a few seconds and needs no tools.
- Search, status filters, paging, the diff selector, scope editing, the schedule modal and
  CSV/JSON export all operate on the API, not on hard-coded markup.

## Live mode (opt-in, passive only)

```bash
python server.py --live
```

- Needs `subfinder` and `dnsx` on `PATH` (projectdiscovery). If they are missing, the run
  is stored as **failed** with a clear message in the UI instead of crashing.
- Runs `subfinder -dL scope.txt -all -silent`, then `dnsx -l subs.txt -a -cname -rdns -json`.
- Every hostname is checked against the authorized scope before it is stored; anything
  outside the scope is dropped.
- Passive enumeration only. No brute force, no fuzzing, no exploitation, no scanning of
  hosts. The **brute-force · 5,000** toggle is display-only in this build and is off by
  default; it is never passed to the tools.

## Files

```
index.html          the dashboard (English labels, CONCEPT MOCKUP badge)
style.css           the design system: #0B0D10 page, #14181D panels, 1px 8% borders,
                    one teal accent (#4FD1C5), semantic status colours, no shadows
app.js              renders everything from the API, client-side search and filters,
                    attack-surface grid, diff selector, exports, run progress
server.py           Flask + SQLite: runs, hosts, scope, settings, exports, run trigger
data/seed.json      seed data loaded on first run (scope, run plan, pinned rows, pools)
data/recon.db       created on first run — delete it (or use --reset) to reseed
requirements.txt    flask
```

## API

| Method | Path | Purpose |
| --- | --- | --- |
| GET | `/api/state` | scope, latest run, counts, history, series, diff, schedule, footer |
| GET | `/api/subdomains?run=&status=&q=&page=` | table rows + counts for a run |
| GET | `/api/runs` | run history |
| GET | `/api/diff?base=&head=` | diff between two runs |
| POST | `/api/run` | start a run (demo simulation or live enumeration) |
| GET | `/api/run/progress?id=` | phases and percentage for the progress panel |
| GET/POST/DELETE | `/api/scope` | authorized scope |
| POST | `/api/settings` | flags and cron line |
| GET | `/api/export?format=csv\|json` | export the current view |

## Notes

- The dashboard is a concept for Project 1. The data in demo mode is illustrative and
  labelled as such in the footer.
- The design uses IBM Plex Sans and IBM Plex Mono from Google Fonts with a system fallback,
  so it still reads cleanly offline.
- SQLite lives in `data/recon.db`. Nothing leaves the machine.
