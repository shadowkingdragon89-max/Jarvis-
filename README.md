# J.A.R.V.I.S. Core Hub v4.3.2

A local-first personal AI hub. J.A.R.V.I.S. is the commander, with
F.R.I.D.A.Y. (engineering) and E.D.I.T.H. (research / security review)
working only in isolated snapshots — they cannot edit the live app.

## What it does

- FastAPI web dashboard with chat, system telemetry, memories, workspace
  files, jobs, calendar, and a work ledger
- Ollama tool use (default model: `qwen2.5:3b`)
- Tools, allow-listed only: system status, weather (Open-Meteo),
  earthquakes (USGS), web search (DuckDuckGo), workspace list/read/create,
  memories, work ledger, ARP-cache inventory, and allow-listed app launch
- No arbitrary shell, eval, or Python execution from model output
- Email inbox/send is an operator dashboard/API action, not an AI tool
- Optional scheduled monitoring and optional Slack / SMTP-to-SMS alerts

## Safety defaults

- Loopback binding only (`127.0.0.1:8000` by default). Startup aborts if
  you try to bind elsewhere.
- API key (at least 32 characters) plus expiring server-side browser
  sessions.
- Files are confined to `JARVIS_WORKSPACE`, and existing files are never
  overwritten by the main workspace tool.
- Network inventory reads the local ARP cache only. It is not a scan.

## Agents

- Start a message with `FRIDAY:` for engineering, debugging, tests, and
  Windows operations, or `EDITH:` for research, analysis, and security
  review. Dedicated Slack channels can route the same way if configured.
- Each agent works in its own snapshot under `workspace/agents/friday`
  or `workspace/agents/edith`.
- J.A.R.V.I.S. reviews agent reports. Agents cannot approve their own
  changes, and the operator has final approval.

## How to run it

This repo is code storage, not a live server. GitHub does not run
J.A.R.V.I.S. for you — run it on your own PC:

1. Install Python, FastAPI, uvicorn, pydantic, and (optionally) psutil.
2. Install Ollama and pull the model, for example:
   `ollama pull qwen2.5:3b`
3. Set a long API key, for example:
   `JARVIS_API_KEY` to a random secret at least 32 characters long.
4. Run:
   `python app.py`
5. Open the dashboard at `http://127.0.0.1:8000` and log in.

## Files in this repo

- `app.py` — J.A.R.V.I.S. Core Hub v4.3.2 (1,294 lines)

Designed, directed, and owned by Brandon.
