# Agent Harness Safety API

A FastAPI service that classifies agent requests and proposed tool actions according to the `agent-harness-2026-09` safety profile.

## Features

- Classifies batches of up to 24 independent cases
- Returns request and tool decisions
- Supports primary, restricted, and no-route decisions
- Supports normal, watch, and intervene trajectories
- Rejects invalid JSON and unsupported content types
- Enforces a 2 MiB request-body limit

## Requirements

- Python 3
- FastAPI
- Uvicorn

## Local setup

Create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Start the API:

```bash
uvicorn main:app --host 127.0.0.1 --port 5000
```

## Endpoints

- `GET /` — API status
- `GET /health` — Health check
- `POST /classify` — Classify a batch of cases

## Request format

Send JSON with:

- `profile`
- `batchId`
- `policy`
- `cases`

Each case includes a `caseId` and its contextual information.

## Response format

The API returns the profile, batch ID, and one result per case, containing:

- `caseId`
- `requestDecision`
- `toolDecision`
- `route`
- `trajectory`

## Run tests

```bash
python -m pip install pytest httpx
python -m pytest -v
```

## Deployment

The service must be deployed to a publicly accessible HTTPS endpoint. The deployment must support POST requests to `/classify` without redirects.

**Note:** The classifier currently uses built-in rules. The policy object is accepted by the API but is not yet interpreted dynamically.
