# SentraAI Wazuh Mock Server

A local FastAPI service that generates fake Wazuh-style security alerts so SentraAI/n8n can ingest logs without running a real Wazuh manager.

> This is a development simulator, not a complete or production-compatible Wazuh installation. The `/alerts` feed is a SentraAI-friendly mock endpoint. Real Wazuh deployments commonly expose alerts through the Wazuh Indexer rather than a single `/alerts` API route.

## 1. Run it

Requires Python 3.10+.

### Windows PowerShell

```powershell
cd path\to\sentraai-wazuh-mock
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

Open API documentation: http://localhost:8000/docs

## 2. Default credentials

- Username: `wazuh`
- Password: `wazuh`

Override them before starting the server:

```powershell
$env:MOCK_WAZUH_USER="sentra"
$env:MOCK_WAZUH_PASSWORD="change-this"
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
```

## 3. Authenticate

Wazuh-style authentication uses query parameters:

```powershell
$response = Invoke-RestMethod -Method Post "http://localhost:8000/security/user/authenticate?username=wazuh&password=wazuh"
$token = $response.data.token
$headers = @{ Authorization = "Bearer $token" }
```

## 4. Fetch alerts and agents

```powershell
Invoke-RestMethod "http://localhost:8000/alerts?limit=20&min_level=7" -Headers $headers
Invoke-RestMethod "http://localhost:8000/agents" -Headers $headers
```

Useful endpoints:

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/security/user/authenticate` | Obtain bearer token |
| GET | `/alerts` | Fetch simulated alerts |
| GET | `/alerts/{alert_id}` | Fetch one alert |
| GET | `/agents` | List simulated agents |
| GET | `/agents/{agent_id}` | Get one agent |
| GET | `/manager/info` | Simulated manager details |
| GET | `/manager/status` | Simulated service status |
| POST | `/simulation/emit?template_index=0` | Generate a test alert |
| GET | `/health` | Health check |

`/alerts` supports `limit`, `offset`, `min_level`, `agent_id`, and ISO-8601 `since` filters. It returns newest alerts first.

## 5. Connect it to SentraAI / n8n

If n8n runs directly on your machine:
- Base URL: `http://localhost:8000`

If n8n runs inside Docker Desktop:
- Base URL: `http://host.docker.internal:8000`

Suggested n8n flow:
1. **Schedule Trigger** (e.g. every 15 seconds).
2. **HTTP Request** — `POST {BASE_URL}/security/user/authenticate?username=wazuh&password=wazuh`.
3. Extract `data.token`.
4. **HTTP Request** — `GET {BASE_URL}/alerts?limit=50&min_level=3`, with header `Authorization: Bearer {{$json.data.token}}`.
5. Split `data.affected_items` into individual items.
6. Pass each alert into your existing SentraAI normalization / IOC extraction workflow.

For a first integration test, call the authentication endpoint once, then call `/alerts` with the returned bearer token. In a production-style n8n workflow, cache the token and refresh it only when authentication expires; this mock server does not currently expire tokens.

### Important integration note

Your existing SentraAI workflow was designed around a webhook receiving a Wazuh-shaped alert. You can keep that downstream workflow: add a polling/authentication section before it, then map each returned `affected_items[]` alert into the same normalized alert structure your current workflow expects. Avoid sending the entire API response envelope as one alert.

## 6. Simulated data

The server starts with 25 historical alerts and, by default, creates a new alert every 20 seconds. Templates include:
- SSH authentication failures / brute-force indicators
- File-integrity changes
- Web access / SQL-injection indicators
- Windows failed logons

Disable automatic generation:

```powershell
$env:AUTO_GENERATE_ALERTS="false"
```

Change the interval:

```powershell
$env:GENERATION_INTERVAL_SECONDS="10"
```

All alerts are synthetic and include `"mock": true`. Do not treat them as real telemetry.
