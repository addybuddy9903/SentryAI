
from __future__ import annotations

import asyncio
import copy
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer


# ==================================================
# CONFIGURATION
# ==================================================

APP_NAME = "SentraAI Wazuh Mock Server"

MOCK_ALERTS_FILE = Path(__file__).parent / "MOCK_ALERTS.json"

API_USER = os.getenv("MOCK_WAZUH_USER", "wazuh")
API_PASSWORD = os.getenv("MOCK_WAZUH_PASSWORD", "wazuh")

AUTO_GENERATE = os.getenv("AUTO_GENERATE_ALERTS", "true").lower() == "true"
GENERATION_INTERVAL = max(
    5, int(os.getenv("GENERATION_INTERVAL_SECONDS", "20"))
)

MAX_ALERTS = 1000


# ==================================================
# LOAD MOCK_ALERTS.json
# ==================================================

def load_mock_alerts() -> list[dict[str, Any]]:
    if not MOCK_ALERTS_FILE.exists():
        raise FileNotFoundError(
            f"Could not find MOCK_ALERTS.json at: {MOCK_ALERTS_FILE}"
        )

    with open(MOCK_ALERTS_FILE, "r", encoding="utf-8") as file:
        alerts = json.load(file)

    if not isinstance(alerts, list) or not alerts:
        raise ValueError(
            "MOCK_ALERTS.json must contain a non-empty JSON array."
        )

    for index, alert in enumerate(alerts):
        if not isinstance(alert, dict):
            raise ValueError(f"Alert at index {index} must be a JSON object.")

        for field in ("rule", "data", "location"):
            if field not in alert:
                raise ValueError(
                    f"Alert at index {index} is missing '{field}'."
                )

        if not isinstance(alert["rule"], dict):
            raise ValueError(f"Alert at index {index}: rule must be an object.")

        if not isinstance(alert["data"], dict):
            raise ValueError(f"Alert at index {index}: data must be an object.")

        if "agent" not in alert and "agent_id" not in alert:
            raise ValueError(
                f"Alert at index {index} needs an 'agent' or 'agent_id' field."
            )

    print(f"[+] Loaded {len(alerts)} alerts from MOCK_ALERTS.json")
    return alerts


ALERT_TEMPLATES = load_mock_alerts()


# ==================================================
# AGENTS
# ==================================================

# Fallback details for templates that use agent_id instead
# of containing a complete agent object.
DEFAULT_AGENTS = {
    "001": {
        "id": "001",
        "name": "test-agent-01",
        "ip": "192.168.1.50",
        "status": "active",
        "os": {"name": "Ubuntu", "version": "22.04"},
    },
    "002": {
        "id": "002",
        "name": "web-server-01",
        "ip": "192.168.1.51",
        "status": "active",
        "os": {"name": "Ubuntu", "version": "22.04"},
    },
    "003": {
        "id": "003",
        "name": "database-server-01",
        "ip": "192.168.1.52",
        "status": "active",
        "os": {"name": "Ubuntu", "version": "24.04"},
    },
    "004": {
        "id": "004",
        "name": "workstation-01",
        "ip": "192.168.1.53",
        "status": "active",
        "os": {"name": "Ubuntu", "version": "22.04"},
    },
    "005": {
        "id": "005",
        "name": "windows-workstation-01",
        "ip": "192.168.1.54",
        "status": "active",
        "os": {"name": "Windows", "version": "11"},
    },
}


def get_agent_for_template(template: dict[str, Any]) -> dict[str, Any]:
    # Preferred format: agent object directly inside MOCK_ALERTS.json.
    if isinstance(template.get("agent"), dict):
        agent = copy.deepcopy(template["agent"])
        agent_id = str(agent.get("id", "000"))

    # Alternative format: agent_id referencing default agent details.
    else:
        agent_id = str(template["agent_id"])

        if agent_id not in DEFAULT_AGENTS:
            raise ValueError(f"Unknown agent_id: {agent_id}")

        agent = copy.deepcopy(DEFAULT_AGENTS[agent_id])

    agent.setdefault("id", agent_id)
    agent.setdefault("name", f"agent-{agent_id}")
    agent.setdefault("ip", "127.0.0.1")
    agent.setdefault("status", "active")
    agent.setdefault("os", {"name": "Unknown", "version": "Unknown"})

    return agent


AGENT_MAP: dict[str, dict[str, Any]] = {}

for template in ALERT_TEMPLATES:
    agent = get_agent_for_template(template)
    AGENT_MAP[agent["id"]] = agent

AGENTS = list(AGENT_MAP.values())


# ==================================================
# APPLICATION STATE
# ==================================================

ALERTS: list[dict[str, Any]] = []
TOKENS: set[str] = set()

_next_alert_number = 1

bearer = HTTPBearer(auto_error=False)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def timestamp_string(value: datetime) -> str:
    return value.isoformat(timespec="milliseconds").replace("+00:00", "Z")


# ==================================================
# ALERT GENERATION
# ==================================================

def create_alert(template_index: int | None = None) -> dict[str, Any]:
    global _next_alert_number

    if not ALERT_TEMPLATES:
        raise RuntimeError("No alert templates are loaded.")

    if template_index is None:
        index = (_next_alert_number - 1) % len(ALERT_TEMPLATES)
    else:
        if not 0 <= template_index < len(ALERT_TEMPLATES):
            raise ValueError("Invalid template index.")
        index = template_index

    template = copy.deepcopy(ALERT_TEMPLATES[index])

    agent = get_agent_for_template(template)

    # Preserve fields from MOCK_ALERTS.json, then add Wazuh-style metadata.
    alert = {
        **template,
        "id": f"mock-{_next_alert_number:06d}",
        "timestamp": timestamp_string(utc_now()),
        "manager": template.get(
            "manager", {"name": "sentraai-mock-manager"}
        ),
        "agent": agent,
        "rule": template["rule"],
        "decoder": template.get("decoder", {"name": "json"}),
        "data": template["data"],
        "location": template["location"],
        "mitre": template.get("mitre", {}),
        "full_log": template.get(
            "full_log",
            f"SIMULATED: {template['rule'].get('description', 'Security alert')}"
        ),
        "mock": True,
    }

    # Remove the alternate agent_id field from the API response.
    alert.pop("agent_id", None)

    _next_alert_number += 1
    return alert


def seed_alerts() -> None:
    """Load every alert from MOCK_ALERTS.json into the initial feed."""

    now = utc_now()

    for index in range(len(ALERT_TEMPLATES)):
        alert = create_alert(index)

        # Give initial alerts staggered timestamps for demonstration.
        alert["timestamp"] = timestamp_string(
            now - timedelta(minutes=(len(ALERT_TEMPLATES) - index) * 3)
        )

        ALERTS.append(alert)

    print(f"[+] Seeded {len(ALERTS)} initial alerts.")


# ==================================================
# AUTHENTICATION
# ==================================================

async def verify_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
) -> str:

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Missing bearer token")

    if credentials.credentials not in TOKENS:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    return credentials.credentials


# ==================================================
# BACKGROUND ALERT GENERATOR
# ==================================================

async def alert_generation_loop() -> None:
    while True:
        await asyncio.sleep(GENERATION_INTERVAL)

        ALERTS.append(create_alert())

        if len(ALERTS) > MAX_ALERTS:
            del ALERTS[:-MAX_ALERTS]


@asynccontextmanager
async def lifespan(app: FastAPI):
    seed_alerts()

    task = None

    if AUTO_GENERATE:
        task = asyncio.create_task(alert_generation_loop())
        print(f"[+] Automatic alert generation every {GENERATION_INTERVAL}s")

    yield

    if task:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


# ==================================================
# FASTAPI APPLICATION
# ==================================================

app = FastAPI(
    title=APP_NAME,
    description="A local Wazuh-like API supplying simulated security alerts to SentraAI.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ==================================================
# GENERAL ENDPOINTS
# ==================================================

@app.get("/")
def root():
    return {
        "service": APP_NAME,
        "status": "running",
        "docs": "/docs",
        "alerts_endpoint": "/alerts",
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
        "alerts_in_memory": len(ALERTS),
        "templates_loaded": len(ALERT_TEMPLATES),
        "auto_generation": AUTO_GENERATE,
        "generation_interval": GENERATION_INTERVAL,
    }


# ==================================================
# AUTHENTICATION ENDPOINT
# ==================================================

@app.post("/security/user/authenticate")
def authenticate(
    username: str = Query(...),
    password: str = Query(...),
):
    if username != API_USER or password != API_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    token = secrets.token_urlsafe(32)
    TOKENS.add(token)

    return {"data": {"token": token}}


# ==================================================
# AGENT ENDPOINTS
# ==================================================

@app.get("/agents")
def get_agents(
    status: str | None = None,
    _token: str = Depends(verify_token),
):
    agents = AGENTS if status is None else [
        agent for agent in AGENTS if agent["status"] == status
    ]

    return {
        "data": {
            "affected_items": agents,
            "total_affected_items": len(agents),
        }
    }


@app.get("/agents/{agent_id}")
def get_agent(
    agent_id: str,
    _token: str = Depends(verify_token),
):
    agent = AGENT_MAP.get(agent_id)

    if agent is None:
        raise HTTPException(status_code=404, detail="Agent not found")

    return {
        "data": {
            "affected_items": [agent],
            "total_affected_items": 1,
        }
    }


# ==================================================
# ALERT ENDPOINTS
# ==================================================

@app.get("/alerts")
def get_alerts(
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    min_level: int | None = Query(None, ge=0, le=15),
    agent_id: str | None = None,
    since: datetime | None = None,
    _token: str = Depends(verify_token),
):
    results = sorted(
        ALERTS,
        key=lambda alert: alert["timestamp"],
        reverse=True,
    )

    if min_level is not None:
        results = [
            alert for alert in results
            if int(alert["rule"].get("level", 0)) >= min_level
        ]

    if agent_id is not None:
        results = [
            alert for alert in results
            if alert["agent"]["id"] == agent_id
        ]

    if since is not None:
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)

        results = [
            alert for alert in results
            if datetime.fromisoformat(
                alert["timestamp"].replace("Z", "+00:00")
            ) >= since
        ]

    total = len(results)
    page = results[offset:offset + limit]

    return {
        "data": {
            "affected_items": page,
            "total_affected_items": total,
            "returned": len(page),
            "limit": limit,
            "offset": offset,
        }
    }


@app.get("/alerts/{alert_id}")
def get_alert(
    alert_id: str,
    _token: str = Depends(verify_token),
):
    alert = next(
        (item for item in ALERTS if item["id"] == alert_id),
        None,
    )

    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")

    return {
        "data": {
            "affected_items": [alert],
            "total_affected_items": 1,
        }
    }


# ==================================================
# MANAGER ENDPOINTS
# ==================================================

@app.get("/manager/info")
def manager_info(_token: str = Depends(verify_token)):
    return {
        "data": {
            "affected_items": [{
                "name": "sentraai-mock-manager",
                "version": "4.9.0-mock",
                "type": "server",
                "status": "running",
            }],
            "total_affected_items": 1,
        }
    }


@app.get("/manager/status")
def manager_status(_token: str = Depends(verify_token)):
    return {
        "data": {
            "affected_items": [{
                "wazuh-modulesd": "running",
                "wazuh-analysisd": "running",
                "wazuh-logcollector": "running",
                "wazuh-remoted": "running",
            }],
            "total_affected_items": 1,
        }
    }


# ==================================================
# SIMULATION ENDPOINTS
# ==================================================

@app.post("/simulation/emit")
def emit_alert(
    template_index: int = Query(0, ge=0),
    _token: str = Depends(verify_token),
):
    if template_index >= len(ALERT_TEMPLATES):
        raise HTTPException(
            status_code=400,
            detail=f"template_index must be between 0 and {len(ALERT_TEMPLATES) - 1}",
        )

    alert = create_alert(template_index)
    ALERTS.append(alert)

    return {
        "data": {
            "affected_items": [alert],
            "total_affected_items": 1,
        }
    }


@app.delete("/simulation/alerts")
def clear_alerts(_token: str = Depends(verify_token)):
    ALERTS.clear()

    return {"message": "In-memory alert feed cleared"}


# ==================================================
# RUN SERVER
# ==================================================

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8000,
        reload=True,
    )
