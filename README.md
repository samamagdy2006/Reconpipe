# Reconpipe — Recon Automation Pipeline

A local Flask + SQLite dashboard for subdomain reconnaissance with authorized scope management, attack-surface view, diffing between runs, run history, schedule settings, and CSV/JSON exports.

## Modes

| Mode | What it does | Data |
| :--- | :--- | :--- |
| **Live (`--live`)** | Passive enumeration of authorized scope domains using `subfinder` and `dnsx`, stored in SQLite with run history and diffing. | Real passive recon output (`A`, `CNAME`, `PTR`) |
| **Demo (default)** | Seeded synthetic data for UI preview and diff testing without external tools. | `.test` hostnames, `10.20.x.x` addresses |

## Run it

```bash
pip install -r requirements.txt
python server.py --live
