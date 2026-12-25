from fastapi.testclient import TestClient

from app.main import app


def test_health_and_metrics_are_repeatable() -> None:
    client = TestClient(app)
    for _ in range(25):
        response = client.get("/health/live")
        assert response.status_code == 200
        assert response.json()["status"] == "alive"
        assert response.headers.get("x-request-id")
    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "sentinelforge_http_requests_total" in metrics.text or "prometheus_client is not installed" in metrics.text
