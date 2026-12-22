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
