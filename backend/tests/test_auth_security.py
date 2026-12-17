from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text

from app import main
from app.db import SessionLocal
from app.models import ApiKey, AuditEvent, Organization, OrganizationMember, Project, Service, User


def _db_available() -> bool:
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False


def test_rate_limit_uses_local_fallback(monkeypatch):
    class FailingRedis:
        @staticmethod
        def from_url(*args, **kwargs):
            raise main.redis.RedisError("redis unavailable")

    monkeypatch.setattr(main.redis, "Redis", FailingRedis)
    main._local_rate_limits.clear()
    assert main._rate_limit("fallback-test", 2, 60) is True
    assert main._rate_limit("fallback-test", 2, 60) is True
    assert main._rate_limit("fallback-test", 2, 60) is False


def test_rate_limit_uses_redis(monkeypatch):
    class FakeRedis:
        count = 0

        def incr(self, key):
            self.count += 1
            return self.count

        def expire(self, key, seconds):
            return True

    fake = FakeRedis()
    monkeypatch.setattr(main.redis.Redis, "from_url", lambda *args, **kwargs: fake)
    assert main._rate_limit("redis-test", 2, 60) is True
    assert main._rate_limit("redis-test", 2, 60) is True
    assert main._rate_limit("redis-test", 2, 60) is False


def test_cookie_secure_flag_follows_environment(monkeypatch):
    monkeypatch.setattr(main.settings, "app_env", "Production")
    assert main._secure_cookies() is True
    monkeypatch.setattr(main.settings, "app_env", "development")
    assert main._secure_cookies() is False


def test_evidence_redaction_removes_credentials():
    redacted = main._redact_evidence({"password": "hidden", "nested": {"api_key": "secret", "message": "Authorization: Bearer abc.def"}})
    assert redacted == {"password": "[REDACTED]", "nested": {"api_key": "[REDACTED]", "message": "Authorization: Bearer [REDACTED]"}}


@pytest.mark.skipif(not _db_available(), reason="PostgreSQL is not available")
def test_project_rbac_and_organization_membership(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    admin_email = f"rbac-admin-{uuid4().hex[:8]}@example.com"
    member_email = f"rbac-member-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    admin_client = TestClient(main.app)
    member_client = TestClient(main.app)
    organization_id = None
    try:
        admin = admin_client.post("/api/v1/auth/register", json={"email": admin_email, "password": password, "organization_name": "RBAC Org"})
        member = member_client.post("/api/v1/auth/register", json={"email": member_email, "password": password, "organization_name": "Member Org"})
        assert admin.status_code == 201 and member.status_code == 201
        admin_token = admin.json()["access_token"]
        member_token = member.json()["access_token"]
        with SessionLocal() as db:
            admin_user = db.scalar(select(User).where(User.email_normalized == admin_email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == admin_user.id))
        admin_headers = {"Authorization": f"Bearer {admin_token}"}
        member_headers = {"Authorization": f"Bearer {member_token}"}
        assert admin_client.post(f"/api/v1/organizations/{organization_id}/members", headers=admin_headers, json={"email": member_email, "role": "reviewer"}).status_code == 201
        created = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "RBAC Demo", "organization_id": str(organization_id)})
        assert created.status_code == 201
        project_id = created.json()["id"]
        hidden = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "RBAC Hidden", "organization_id": str(organization_id)})
        assert hidden.status_code == 201
        hidden_project_id = hidden.json()["id"]
        assert admin_client.post(f"/api/v1/projects/{project_id}/members", headers=admin_headers, json={"email": member_email, "role": "reviewer"}).status_code == 201
        visible_projects = member_client.get("/api/v1/projects", headers=member_headers)
        assert visible_projects.status_code == 200
        assert {project["id"] for project in visible_projects.json()["projects"]} == {project_id}
        assert member_client.get(f"/api/v1/projects/{hidden_project_id}/audit", headers=member_headers).status_code == 403
        assert member_client.get(f"/api/v1/projects/{project_id}/audit", headers=member_headers).status_code == 200
        telemetry = {"deduplication_key": f"evt-{uuid4().hex}", "severity": "error", "payload": {"message": "checkout failed"}}
        ingested = admin_client.post(f"/api/v1/projects/{project_id}/events/logs", headers=admin_headers, json=telemetry)
        assert ingested.status_code == 201
        body = ingested.json()
        assert body["event_id"] and body["event_type"] == "logs" and body["deduplication_key"] == telemetry["deduplication_key"] and body["incident_id"]
        assert admin_client.post(f"/api/v1/projects/{project_id}/events/logs", headers=admin_headers, json=telemetry).status_code == 409
        assert admin_client.post(f"/api/v1/projects/{project_id}/events/metrics", headers=admin_headers, json={**telemetry, "deduplication_key": f"metric-{uuid4().hex}"}).status_code == 201
        assert admin_client.post(f"/api/v1/projects/{project_id}/events/business", headers=admin_headers, json={**telemetry, "deduplication_key": f"business-{uuid4().hex}"}).status_code == 201
        assert member_client.post(f"/api/v1/projects/{project_id}/events/logs", headers=member_headers, json=telemetry).status_code == 403
        fingerprint = f"fp-{uuid4().hex}"
        incident = admin_client.post(f"/api/v1/projects/{project_id}/incidents", headers=admin_headers, json={"title": "Checkout failure", "fingerprint": fingerprint})
        assert incident.status_code == 201
        incident_id = incident.json()["id"]
        duplicate = admin_client.post(f"/api/v1/projects/{project_id}/incidents", headers=admin_headers, json={"title": "Checkout failure again", "fingerprint": fingerprint})
        assert duplicate.status_code == 201 and duplicate.json()["deduplicated"] is True and duplicate.json()["id"] == incident_id
        assert member_client.get(f"/api/v1/projects/{project_id}/incidents", headers=member_headers).status_code == 200
        assert member_client.get(f"/api/v1/incidents/{incident_id}", headers=member_headers).status_code == 200
        assert member_client.patch(f"/api/v1/incidents/{incident_id}/status", headers=member_headers, json={"status": "investigating"}).status_code == 200
        assert member_client.post("/api/v1/projects", headers=member_headers, json={"name": "Unauthorized", "organization_id": str(organization_id)}).status_code == 403
    finally:
        with SessionLocal() as db:
            users = db.scalars(select(User).where(User.email_normalized.in_([admin_email, member_email]))).all()
            org_ids = [org.id for user in users for org in [db.get(Organization, m.organization_id) for m in user.memberships] if org]
            for user in users:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user.id))
            for org_id in set(org_ids):
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == org_id))
            for org_id in set(org_ids):
                db.execute(delete(Project).where(Project.organization_id == org_id))
            for user in users:
                db.delete(user)
            for org_id in set(org_ids):
                org = db.get(Organization, org_id)
                if org:
                    db.delete(org)
            db.commit()


@pytest.mark.skipif(not _db_available(), reason="PostgreSQL is not available")
def test_telemetry_api_key_scope_revocation_and_audit(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    email = f"telemetry-key-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    organization_id = None
    project_ids = []
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Telemetry Key Org"})
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
        first = client.post("/api/v1/projects", headers=headers, json={"name": "Key Source Project", "organization_id": str(organization_id)})
        second = client.post("/api/v1/projects", headers=headers, json={"name": "Key Other Project", "organization_id": str(organization_id)})
        assert first.status_code == 201 and second.status_code == 201
        project_id = first.json()["id"]
        other_project_id = second.json()["id"]
        project_ids.extend([project_id, other_project_id])
        with SessionLocal() as db:
            service_one = Service(project_id=project_id, name="Checkout API", slug=f"checkout-{uuid4().hex[:8]}", environment="test")
            service_two = Service(project_id=project_id, name="Billing API", slug=f"billing-{uuid4().hex[:8]}", environment="test")
            db.add_all([service_one, service_two])
            db.commit()
            service_one_id, service_two_id = str(service_one.id), str(service_two.id)
        key_response = client.post(f"/api/v1/projects/{project_id}/api-keys", headers=headers, json={"name": "Checkout collector", "service_id": service_one_id})
        assert key_response.status_code == 201
        key_data = key_response.json()
        api_key = key_data["api_key"]
        assert api_key.startswith("sfk_") and "key_hash" not in key_data
        telemetry = {"service_id": service_one_id, "deduplication_key": f"key-event-{uuid4().hex}", "severity": "info", "payload": {"source": "api-key-test"}}
        accepted = client.post(f"/api/v1/projects/{project_id}/events/logs", headers={"X-API-Key": api_key}, json=telemetry)
        assert accepted.status_code == 201
        wrong_project = client.post(f"/api/v1/projects/{other_project_id}/events/logs", headers={"X-API-Key": api_key}, json={**telemetry, "deduplication_key": f"wrong-project-{uuid4().hex}"})
        assert wrong_project.status_code == 401
        wrong_service = client.post(f"/api/v1/projects/{project_id}/events/logs", headers={"X-API-Key": api_key}, json={**telemetry, "service_id": service_two_id, "deduplication_key": f"wrong-service-{uuid4().hex}"})
        assert wrong_service.status_code == 403
        revoked = client.post(f"/api/v1/api-keys/{key_data['id']}/revoke", headers=headers)
        assert revoked.status_code == 200
        after_revoke = client.post(f"/api/v1/projects/{project_id}/events/logs", headers={"X-API-Key": api_key}, json={**telemetry, "deduplication_key": f"revoked-{uuid4().hex}"})
        assert after_revoke.status_code == 401
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)).all())
            assert {"telemetry.api_key.created", "telemetry.ingested", "telemetry.api_key.scope_denied", "telemetry.api_key.rejected", "telemetry.api_key.revoked"}.issubset(actions)
    finally:
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            if user:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user.id))
                if organization_id:
                    db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.id.in_(project_ids)))
                db.delete(user)
            if organization_id:
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            db.commit()


@pytest.mark.skipif(not _db_available(), reason="PostgreSQL is not available")
def test_authentication_acceptance_flow(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    email = f"auth-test-{uuid4().hex[:10]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Auth Test Org"})
        assert registered.status_code == 201
        assert client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Auth Test Org"}).status_code == 409

        login = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        assert login.status_code == 200
        access_token = login.json()["access_token"]
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {access_token}"}).status_code == 200
        assert client.get("/api/v1/auth/me", headers={"Authorization": "Bearer invalid"}).status_code == 401

        old_refresh = client.cookies.get("sentinelforge_refresh")
        assert old_refresh
        assert client.post("/api/v1/auth/refresh", cookies={"sentinelforge_refresh": old_refresh}).status_code == 200
        assert client.cookies.get("sentinelforge_refresh") != old_refresh
        assert client.post("/api/v1/auth/refresh", cookies={"sentinelforge_refresh": old_refresh}).status_code == 401

        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            assert user
            for _ in range(5):
                response = client.post("/api/v1/auth/login", json={"email": email, "password": "WrongPassword12!"})
                assert response.status_code == 401
            db.refresh(user)
            assert user.failed_login_attempts == 5
            assert user.locked_until is not None
        assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 429

        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            user.locked_until = datetime.now(timezone.utc) - timedelta(seconds=1)
            db.commit()
        assert client.post("/api/v1/auth/login", json={"email": email, "password": password}).status_code == 200

        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            assert user.failed_login_attempts == 0
            assert user.locked_until is None
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.actor_user_id == user.id)).all())
            assert "auth.register" in actions
            assert "auth.login.success" in actions
            assert "auth.login.locked" in actions
            assert "auth.refresh.rotated" in actions
            assert "auth.refresh.reuse_detected" in actions
            audited = db.scalars(select(AuditEvent).where(AuditEvent.actor_user_id == user.id)).all()
            assert all(event.request_id for event in audited)
            assert all(event.target_type for event in audited)
    finally:
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            if user:
                org_ids = [m.organization_id for m in user.memberships]
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user.id))
                for org_id in org_ids:
                    db.execute(delete(AuditEvent).where(AuditEvent.organization_id == org_id))
                db.delete(user)
                for org_id in org_ids:
                    org = db.get(Organization, org_id)
                    if org:
                        db.delete(org)
                db.commit()
