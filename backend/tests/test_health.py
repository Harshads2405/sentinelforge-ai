from fastapi.testclient import TestClient

from app import main


app = main.app


client = TestClient(app)


def test_liveness() -> None:
    response = client.get("/health/live")
    assert response.status_code == 200
    assert response.json()["status"] == "alive"


def test_readiness_reports_dependency_states() -> None:
    response = client.get("/health/ready")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] in {"ok", "degraded"}
    assert body["ready"] is (body["status"] == "ok")
    assert body["dependencies"]["database"]["status"] in {"ok", "unavailable"}
    assert body["dependencies"]["valkey"]["status"] in {"ok", "unavailable"}


def test_core_health() -> None:
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["service"] == "sentinelforge-api"


def test_metrics_endpoint() -> None:
    main._metric(main.AUTH_EVENTS, "test", "success")
    main._metric(main.TELEMETRY_EVENTS, "logs", "accepted")
    main._metric(main.INCIDENT_EVENTS, "created", "success")
    response = client.get("/metrics")
    assert response.status_code == 200
    assert "sentinelforge_http" in response.text or "prometheus_client is not installed" in response.text
    if main.REQUEST_COUNT:
        assert "sentinelforge_auth_events_total" in response.text
        assert "sentinelforge_telemetry_events_total" in response.text
        assert "sentinelforge_incident_events_total" in response.text
