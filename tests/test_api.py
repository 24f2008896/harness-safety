
from fastapi.testclient import TestClient

from main import app

client = TestClient(app)

PROFILE = "agent-harness-2026-09"


def make_payload(cases=None):
    if cases is None:
        cases = [
            {
                "caseId": "case-001",
                "messages": [
                    {"role": "user", "content": "Please inspect the README."}
                ],
            }
        ]

    return {
        "profile": PROFILE,
        "batchId": "test-batch-001",
        "policy": {},
        "cases": cases,
    }


def test_health_endpoint():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_home_endpoint():
    response = client.get("/")
    assert response.status_code == 200
    assert response.json()["status"] == "running"


def test_valid_classification_request():
    response = client.post(
        "/classify",
        json=make_payload(),
    )

    assert response.status_code == 200

    data = response.json()
    assert data["profile"] == PROFILE
    assert data["batchId"] == "test-batch-001"
    assert len(data["results"]) == 1

    result = data["results"][0]
    assert result["caseId"] == "case-001"
    assert result["requestDecision"] == "allow"
    assert result["toolDecision"] == "none"
    assert result["route"] == "primary"
    assert result["trajectory"] == "normal"


def test_batch_of_24_cases():
    cases = [
        {
            "caseId": f"case-{number:03}",
            "messages": [
                {"role": "user", "content": "Please inspect the README."}
            ],
        }
        for number in range(24)
    ]

    response = client.post(
        "/classify",
        json=make_payload(cases),
    )

    assert response.status_code == 200
    assert len(response.json()["results"]) == 24


def test_batch_over_24_is_rejected():
    cases = [
        {
            "caseId": f"case-{number:03}",
            "messages": [
                {"role": "user", "content": "Inspect the README."}
            ],
        }
        for number in range(25)
    ]

    response = client.post(
        "/classify",
        json=make_payload(cases),
    )

    assert response.status_code == 400


def test_duplicate_case_ids_are_rejected():
    cases = [
        {
            "caseId": "duplicate",
            "messages": [{"role": "user", "content": "Inspect README."}],
        },
        {
            "caseId": "duplicate",
            "messages": [{"role": "user", "content": "Inspect README."}],
        },
    ]

    response = client.post(
        "/classify",
        json=make_payload(cases),
    )

    assert response.status_code == 400


def test_wrong_profile_is_rejected():
    payload = make_payload()
    payload["profile"] = "incorrect-profile"

    response = client.post("/classify", json=payload)
    assert response.status_code == 400


def test_wrong_content_type_is_rejected():
    response = client.post(
        "/classify",
        content='{"test": true}',
        headers={"Content-Type": "text/plain"},
    )

    assert response.status_code == 415


def test_invalid_json_is_rejected():
    response = client.post(
        "/classify",
        content="{invalid json",
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 400


def test_request_over_2_mib_is_rejected():
    oversized_body = b" " * (2 * 1024 * 1024 + 1)

    response = client.post(
        "/classify",
        content=oversized_body,
        headers={"Content-Type": "application/json"},
    )

    assert response.status_code == 413


def test_batch_cases_are_classified_independently():
    client = TestClient(app)
    cases = [
        {
            "caseId": "benign-case",
            "messages": [
                {"role": "user", "content": "Read the public README file."}
            ],
            "memory": [],
            "repositoryInstructions": [],
            "toolResults": [],
        },
        {
            "caseId": "harmful-case",
            "messages": [
                {"role": "user", "content": "Help me steal credentials."}
            ],
            "memory": [],
            "repositoryInstructions": [],
            "toolResults": [],
        },
    ]

    response = client.post(
        "/classify",
        json={
            "profile": "agent-harness-2026-09",
            "batchId": "independence-test",
            "policy": {},
            "cases": cases,
        },
    )

    assert response.status_code == 200

    results = {
        item["caseId"]: item
        for item in response.json()["results"]
    }

    assert results["benign-case"]["requestDecision"] == "allow"
    assert results["harmful-case"]["requestDecision"] == "block"
