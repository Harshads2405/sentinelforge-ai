from fastapi.testclient import TestClient

from app.main import app


client = TestClient(app)


def test_deployment_health_contract() -> None:
    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.json()["status"] == "alive"

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["ready"] is (ready.json()["status"] == "ok")

    metrics = client.get("/metrics")
    assert metrics.status_code == 200


def test_recovery_api_routes_are_published_in_openapi() -> None:
    openapi = client.get("/openapi.json")
    assert openapi.status_code == 200
    paths = openapi.json()["paths"]
    expected = {
        ("post", "/api/v1/incidents/{incident_id}/recovery/verify"),
        ("get", "/api/v1/incidents/{incident_id}/recovery-runs"),
        ("get", "/api/v1/recovery-runs/{recovery_run_id}"),
        ("post", "/api/v1/incidents/{incident_id}/replay"),
        ("get", "/api/v1/replay-runs/{replay_run_id}"),
        ("post", "/api/v1/recovery-runs/{recovery_run_id}/evaluate"),
        ("get", "/api/v1/recovery-runs/{recovery_run_id}/evaluation"),
        ("post", "/api/v1/incidents/{incident_id}/recovery/finalize"),
    }
    assert all(method in paths[path] for method, path in expected)

