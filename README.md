# Reconpipe — Recon Automation Pipeline

Local, single-user Flask + SQLite web dashboard for a passive subdomain reconnaissance and Attack Surface Management (ASM) pipeline built around `subfinder` and `dnsx`. It enforces an authorized domain/wildcard scope, stores full run snapshots in SQLite (`runs`, `hosts`, `scope`, `settings`), computes run-to-run diffs and out-of-range lab IP flags, and provides a single-page UI with Blush/Rose themes, search, status filters, run history, and CSV/JSON exports. Runs in `demo` mode on synthetic data by default or `live` mode via `subfinder`/`dnsx` on `PATH`—with no active scanning, brute force, fuzzing, or exploitation.

## Key Features
- **Scope-first & passive-only:** Validates domains and wildcards (`*.lab.acme.test`) before storage and drops out-of-scope hosts.
- **Single source of truth:** Counts, sparklines, attack-surface grid, tables, diffs, and exports are computed from SQLite.
- **Run snapshots & diffs:** Tracks `new`, `changed`, `removed`, `unresolved`, and `unchanged` hosts across runs with progress polling.
- **Two modes & themes:** Offline `demo` mode (`python server.py`), `live` mode (`python server.py --live`), reset (`--reset`), and Blush/Rose themes persisted in `localStorage`.

## Honest Boundaries
- `brute force - 5,000` is display-only; other toggles and schedule edits persist in settings without altering pipeline runs or installing system `crontab` entries.
- Permission notes and log-size labels reflect seeded display metadata.
-
