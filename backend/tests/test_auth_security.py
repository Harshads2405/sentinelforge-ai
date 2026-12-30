import os
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select, text

from app import main
from app import email_service
from app import rag_service
from app import execution_service
from app import repository_indexer
from scripts import process_analysis_jobs
from app.config import Settings
from app.db import SessionLocal
from app.models import AnalysisRun, ApiKey, AuditEvent, ExternalIdentity, KnowledgeDocument, OidcLoginState, Organization, OrganizationMember, Project, ProjectMember, RecoveryRun, RemediationExecution, RemediationProposal, Repository, RepositorySnapshot, Service, User


def _db_available() -> bool:
    try:
        with SessionLocal() as db:
            db.execute(text("SELECT 1"))
        return True
    except Exception:
        return False

def _skip_db_test() -> bool:
    if os.getenv("SENTINELFORGE_REQUIRE_POSTGRES_TESTS") == "1":
        return False
    return not _db_available()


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


def test_production_email_delivery_uses_smtp_and_action_link(monkeypatch):
    sent = []
    class FakeSmtp:
        def __init__(self, host, port, timeout):
            assert (host, port, timeout) == ("smtp.example.com", 587, 10)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def ehlo(self):
            return None

        def starttls(self, context):
            assert context is not None

        def login(self, username, password):
            assert (username, password) == ("smtp-user", "smtp-password")

        def send_message(self, message):
            sent.append(message)

    monkeypatch.setattr(email_service.smtplib, "SMTP", FakeSmtp)
    monkeypatch.setattr(main.settings, "app_env", "production")
    monkeypatch.setattr(main.settings, "email_provider", "smtp")
    monkeypatch.setattr(main.settings, "email_from", "security@sentinelforge.example")
    monkeypatch.setattr(main.settings, "email_action_base_url", "https://app.example.com")
    monkeypatch.setattr(main.settings, "smtp_host", "smtp.example.com")
    monkeypatch.setattr(main.settings, "smtp_port", 587)
    monkeypatch.setattr(main.settings, "smtp_username", "smtp-user")
    monkeypatch.setattr(main.settings, "smtp_password", "smtp-password")
    email_service.send_verification_email("person@example.com", "opaque-token", main.settings)
    assert len(sent) == 1
    assert sent[0]["To"] == "person@example.com"
    assert "https://app.example.com/verify-email?token=opaque-token" in sent[0].get_body(preferencelist=("plain",)).get_content()


def test_production_email_fails_closed_without_provider(monkeypatch):
    monkeypatch.setattr(main.settings, "app_env", "production")
    monkeypatch.setattr(main.settings, "email_provider", "disabled")
    with pytest.raises(email_service.EmailDeliveryError):
        email_service.send_email("person@example.com", "Subject", "body", "<p>body</p>", main.settings)


def test_production_configuration_requires_secure_origins_and_email():
    with pytest.raises(ValueError):
        Settings(app_env="production", jwt_secret="x" * 48, frontend_origin="http://localhost:3000", email_provider="disabled")
    settings = Settings(app_env="production", jwt_secret="x" * 48, frontend_origin="https://app.example.com", email_provider="smtp", email_from="security@example.com", email_action_base_url="https://app.example.com", smtp_host="smtp.example.com", execution_backend="container")
    assert settings.max_request_bytes == 1_048_576


def test_production_rag_rejects_local_ollama_endpoint():
    with pytest.raises(ValueError, match="localhost OLLAMA_BASE_URL"):
        Settings(
            app_env="production",
            jwt_secret="x" * 48,
            frontend_origin="https://app.example.com",
            email_provider="smtp",
            email_from="security@example.com",
            email_action_base_url="https://app.example.com",
            smtp_host="smtp.example.com",
            execution_backend="container",
            rag_enabled=True,
            rag_async_ingestion=True,
            ollama_base_url="http://127.0.0.1:11434",
        )

    settings = Settings(
        app_env="production",
        jwt_secret="x" * 48,
        frontend_origin="https://app.example.com",
        email_provider="smtp",
        email_from="security@example.com",
        email_action_base_url="https://app.example.com",
        smtp_host="smtp.example.com",
        execution_backend="container",
        rag_enabled=True,
        rag_async_ingestion=True,
        ollama_base_url="https://ollama.internal.example.com",
    )
    assert settings.ollama_base_url.startswith("https://")


def test_security_headers_and_request_size_limit(monkeypatch):
    monkeypatch.setattr(main.settings, "max_request_bytes", 1024)
    client = TestClient(main.app)
    health = client.get("/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"
    assert health.headers["referrer-policy"] == "no-referrer"
    assert client.post("/api/v1/auth/login", content="x" * 2048, headers={"content-type": "application/json"}).status_code == 413


def test_repository_secret_provider_returns_only_configured_token(monkeypatch):
    monkeypatch.setattr(main.settings, "repository_secret_provider", "environment")
    monkeypatch.setenv("SENTINELFORGE_GIT_SECRET", '{"token":"repo-token-value","username":"ignored"}')
    assert main._resolve_repository_secret("env://SENTINELFORGE_GIT_SECRET") == "repo-token-value"


def test_repository_secret_provider_rejects_unconfigured_reference(monkeypatch):
    monkeypatch.setattr(main.settings, "repository_secret_provider", "external")
    with pytest.raises(main.HTTPException) as error:
        main._resolve_repository_secret("secret://git/checkout")
    assert error.value.status_code == 503


def test_validation_execution_rejects_non_allowlisted_profile():
    with pytest.raises(execution_service.ValidationExecutionError):
        execution_service.run_validation("https://github.com/example/repository.git", "main", "commit", "diff", "arbitrary_shell", 30)
    assert set(execution_service.allowed_test_profiles()) == {"node_test", "python_compile", "python_pytest"}


def test_git_runner_preserves_runtime_environment(monkeypatch):
    captured = {}

    def fake_run(command, **kwargs):
        captured.update(kwargs["env"])
        return repository_indexer.subprocess.CompletedProcess(command, 0, stdout="ok", stderr="")

    monkeypatch.setattr(repository_indexer.subprocess, "run", fake_run)
    assert repository_indexer._run_git(["version"]) == "ok"
    assert captured["PATH"] == os.environ.get("PATH", "")
    assert captured["GIT_TERMINAL_PROMPT"] == "0"
    assert captured["GIT_CONFIG_NOSYSTEM"] == "1"


def test_validation_execution_timeout_redacts_output(monkeypatch):
    def fake_git(args, cwd=None, timeout=60, token=None):
        if args[0] == "clone":
            from pathlib import Path
            Path(args[-1]).mkdir(parents=True, exist_ok=True)
        return "commit-timeout" if args[0] == "rev-parse" else ""

    def fake_run(*args, **kwargs):
        raise execution_service.subprocess.TimeoutExpired(kwargs.get("args", args[0]), kwargs.get("timeout", 5), output="Bearer super-secret", stderr="token=super-secret")

    monkeypatch.setattr(execution_service, "_run_git", fake_git)
    monkeypatch.setattr(execution_service.subprocess, "run", fake_run)
    result = execution_service.run_validation("https://github.com/example/repository.git", "main", "commit-timeout", "diff", "python_compile", 30)
    assert result["status"] == "timed_out"
    assert "super-secret" not in result["stdout"] + result["stderr"]
    assert "[REDACTED]" in result["stdout"] + result["stderr"]
    assert result["workspace_metadata"]["workspace_destroyed"] is True


def test_container_validation_is_network_isolated(monkeypatch):
    captured = {}

    def fake_git(args, cwd=None, timeout=60, token=None):
        if args[0] == "clone":
            from pathlib import Path
            Path(args[-1]).mkdir(parents=True, exist_ok=True)
        return "commit-container" if args[0] == "rev-parse" else ""

    def fake_which(runtime):
        return runtime

    def fake_run(command, **kwargs):
        captured["command"] = command
        return execution_service.subprocess.CompletedProcess(command, 0, stdout="PASS", stderr="")

    monkeypatch.setattr(execution_service, "_run_git", fake_git)
    monkeypatch.setattr(execution_service.shutil, "which", fake_which)
    monkeypatch.setattr(execution_service.subprocess, "run", fake_run)
    monkeypatch.setattr(execution_service, "get_settings", lambda: Settings(app_env="test", jwt_secret="x" * 48, execution_backend="container"))
    result = execution_service.run_validation("https://github.com/example/repository.git", "main", "commit-container", "diff", "python_compile", 30)
    assert result["status"] == "passed"
    assert "--network" in captured["command"] and captured["command"][captured["command"].index("--network") + 1] == "none"
    assert "--read-only" in captured["command"]
    assert "--mount" in captured["command"]
    assert result["workspace_metadata"]["isolation_backend"] == "container"


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_incident_analysis_persists_redacted_run(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    seen_context = {}

    def fake_analysis(context):
        seen_context.update(context)
        return {"summary": "Pool exhaustion identified", "root_cause": "Unsafe pool sizing", "candidate_paths": ["services/checkout/pool.py"], "patch_diff": "diff --git a/services/checkout/pool.py b/services/checkout/pool.py\n--- a/services/checkout/pool.py\n+++ b/services/checkout/pool.py\n@@\n-max_pool = 100\n+max_pool = min(configured_pool, 100)\n", "rationale": "Bound the pool size to the configured safe maximum.", "test_strategy": "Run checkout pool tests.", "rollback_strategy": "Revert the approved commit.", "risk": "medium", "confidence": 0.8}

    monkeypatch.setattr(main, "generate_incident_analysis", fake_analysis)
    email = f"analysis-test-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    organization_id = None
    project_ids = []
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Analysis Org"})
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
        project = client.post("/api/v1/projects", headers=headers, json={"name": "Analysis Project", "organization_id": str(organization_id)})
        assert project.status_code == 201
        project_id = project.json()["id"]; project_ids.append(project_id)
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            repository = Repository(project_id=project_id, connected_by_user_id=user.id, url="https://github.com/example/analysis.git", provider="git", default_branch="main", status="synced", last_commit_sha="commit-analysis-001")
            db.add(repository); db.flush()
            db.add(RepositorySnapshot(repository_id=repository.id, project_id=project_id, commit_sha="commit-analysis-001", status="completed", snapshot_metadata={"files": [{"path": "services/checkout/pool.py", "language": "python"}], "services": ["checkout"]}))
            db.commit()
        incident = client.post(f"/api/v1/projects/{project_id}/incidents", headers=headers, json={"title": "Checkout pool failure", "fingerprint": f"analysis-{uuid4().hex}"})
        assert incident.status_code == 201
        evidence = client.post(f"/api/v1/incidents/{incident.json()['id']}/evidence", headers=headers, json={"source_type": "trace", "source_reference": "pool.py", "content": {"message": "failure", "api_key": "must-not-reach-model"}})
        assert evidence.status_code == 201
        run = client.post(f"/api/v1/incidents/{incident.json()['id']}/remediation/analyze", headers=headers)
        assert run.status_code == 201 and run.json()["status"] == "completed"
        assert seen_context["evidence"][0]["content"]["api_key"] == "[REDACTED]"
        fetched = client.get(f"/api/v1/analysis-runs/{run.json()['id']}", headers=headers)
        assert fetched.status_code == 200 and fetched.json()["result"]["confidence"] == 0.8
        proposal = client.post(f"/api/v1/analysis-runs/{run.json()['id']}/proposal", headers=headers)
        assert proposal.status_code == 201 and proposal.json()["base_commit_sha"] == "commit-analysis-001" and len(proposal.json()["patch_digest"]) == 64
        proposal_detail = client.get(f"/api/v1/remediation-proposals/{proposal.json()['id']}", headers=headers)
        assert proposal_detail.status_code == 200 and proposal_detail.json()["patch_diff"].startswith("diff --git")
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)).all())
            assert {"remediation.analysis.completed", "remediation.proposal.created"}.issubset(actions)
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


@pytest.mark.skipif(not os.getenv("SENTINELFORGE_REQUIRE_VALKEY_TESTS"), reason="Valkey integration is enabled in CI only")
def test_rate_limit_uses_real_valkey():
    key = f"integration-{uuid4().hex}"
    client = main.redis.Redis.from_url(main.settings.rate_limit_redis_url, decode_responses=True)
    client.delete(f"sentinelforge:ratelimit:{key}")
    try:
        assert main._rate_limit(key, 2, 60) is True
        assert main._rate_limit(key, 2, 60) is True
        assert main._rate_limit(key, 2, 60) is False
    finally:
        client.delete(f"sentinelforge:ratelimit:{key}")


def test_cookie_secure_flag_follows_environment(monkeypatch):
    monkeypatch.setattr(main.settings, "app_env", "Production")
    assert main._secure_cookies() is True
    monkeypatch.setattr(main.settings, "app_env", "development")
    assert main._secure_cookies() is False


def test_evidence_redaction_removes_credentials():
    redacted = main._redact_evidence({"password": "hidden", "nested": {"api_key": "secret", "message": "Authorization: Bearer abc.def"}})
    assert redacted == {"password": "[REDACTED]", "nested": {"api_key": "[REDACTED]", "message": "Authorization: Bearer [REDACTED]"}}


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_investigation_evidence_timeline_notes_assignment_and_rbac(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(main.settings, "rag_enabled", True)
    monkeypatch.setattr(main, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(rag_service, "embed_text", lambda value, settings: [0.1] * 768)
    admin_email = f"investigation-admin-{uuid4().hex[:8]}@example.com"
    reviewer_email = f"investigation-reviewer-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    admin_client, reviewer_client = TestClient(main.app), TestClient(main.app)
    organization_id = None
    project_ids = []
    try:
        admin_response = admin_client.post("/api/v1/auth/register", json={"email": admin_email, "password": password, "organization_name": "Investigation Org"})
        reviewer_response = reviewer_client.post("/api/v1/auth/register", json={"email": reviewer_email, "password": password, "organization_name": "Reviewer Org"})
        assert admin_response.status_code == 201 and reviewer_response.status_code == 201
        admin_headers = {"Authorization": f"Bearer {admin_response.json()['access_token']}"}
        reviewer_headers = {"Authorization": f"Bearer {reviewer_response.json()['access_token']}"}
        with SessionLocal() as db:
            admin_user = db.scalar(select(User).where(User.email_normalized == admin_email))
            reviewer_user = db.scalar(select(User).where(User.email_normalized == reviewer_email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == admin_user.id))
            reviewer_id = str(reviewer_user.id)
        assert admin_client.post(f"/api/v1/organizations/{organization_id}/members", headers=admin_headers, json={"email": reviewer_email, "role": "reviewer"}).status_code == 201
        project_response = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "Investigation Project", "organization_id": str(organization_id)})
        hidden_response = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "Hidden Investigation Project", "organization_id": str(organization_id)})
        assert project_response.status_code == 201 and hidden_response.status_code == 201
        project_id, hidden_project_id = project_response.json()["id"], hidden_response.json()["id"]
        project_ids.extend([project_id, hidden_project_id])
        assert admin_client.post(f"/api/v1/projects/{project_id}/members", headers=admin_headers, json={"email": reviewer_email, "role": "reviewer"}).status_code == 201
        incident_response = admin_client.post(f"/api/v1/projects/{project_id}/incidents", headers=admin_headers, json={"title": "Investigation failure", "fingerprint": f"investigation-{uuid4().hex}"})
        assert incident_response.status_code == 201
        incident_id = incident_response.json()["id"]
        evidence_payload = {"source_type": "manual", "source_reference": "trace-001", "content": {"message": "failure", "token": "do-not-store"}, "correlation_id": "corr-001"}
        evidence_response = admin_client.post(f"/api/v1/incidents/{incident_id}/evidence", headers=admin_headers, json=evidence_payload)
        assert evidence_response.status_code == 201 and evidence_response.json()["deduplicated"] is False
        duplicate_response = admin_client.post(f"/api/v1/incidents/{incident_id}/evidence", headers=admin_headers, json=evidence_payload)
        assert duplicate_response.status_code == 201 and duplicate_response.json()["deduplicated"] is True
        evidence_list = reviewer_client.get(f"/api/v1/incidents/{incident_id}/evidence?limit=1&offset=0", headers=reviewer_headers)
        assert evidence_list.status_code == 200 and evidence_list.json()["total"] == 1 and evidence_list.json()["evidence"][0]["content"]["token"] == "[REDACTED]"
        assert reviewer_client.post(f"/api/v1/incidents/{incident_id}/notes", headers=reviewer_headers, json={"body": "Reviewed trace evidence"}).status_code == 201
        notes = reviewer_client.get(f"/api/v1/incidents/{incident_id}/notes", headers=reviewer_headers)
        assert notes.status_code == 200 and notes.json()["total"] == 1
        assignment = admin_client.patch(f"/api/v1/incidents/{incident_id}/assignment", headers=admin_headers, json={"assignee_user_id": reviewer_id, "status": "assigned"})
        assert assignment.status_code == 200 and assignment.json()["assignee_user_id"] == reviewer_id
        timeline = reviewer_client.get(f"/api/v1/incidents/{incident_id}/timeline?limit=1", headers=reviewer_headers)
        assert timeline.status_code == 200 and timeline.json()["total"] >= 1 and len(timeline.json()["entries"]) == 1
        hidden_incident = admin_client.post(f"/api/v1/projects/{hidden_project_id}/incidents", headers=admin_headers, json={"title": "Hidden failure", "fingerprint": f"hidden-{uuid4().hex}"})
        assert hidden_incident.status_code == 201
        assert reviewer_client.get(f"/api/v1/incidents/{hidden_incident.json()['id']}/evidence", headers=reviewer_headers).status_code == 403
        assert reviewer_client.patch(f"/api/v1/incidents/{incident_id}/assignment", headers=reviewer_headers, json={"assignee_user_id": reviewer_id}).status_code == 403
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)).all())
            assert {"investigation.evidence.created", "investigation.note.created", "investigation.assignment.updated"}.issubset(actions)
            sources = db.scalars(select(KnowledgeDocument.source_type).where(KnowledgeDocument.project_id == project_id)).all()
            assert {"incident_evidence", "investigation_note"}.issubset(set(sources))
            assert "knowledge.auto_ingested" in actions
    finally:
        with SessionLocal() as db:
            users = db.scalars(select(User).where(User.email_normalized.in_([admin_email, reviewer_email]))).all()
            org_ids = {membership.organization_id for user in users for membership in user.memberships}
            for org_id in org_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == org_id))
            db.execute(delete(Project).where(Project.id.in_(project_ids)))
            for user in users:
                db.delete(user)
            for org_id in org_ids:
                organization = db.get(Organization, org_id)
                if organization:
                    db.delete(organization)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_repository_sync_context_and_remediation_plan(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(main.settings, "rag_enabled", True)
    monkeypatch.setattr(main, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(rag_service, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(main, "sync_repository", lambda *args, **kwargs: {"commit_sha": "abc123", "metadata": {"files": [{"path": "services/checkout/pool.py", "language": "python"}], "file_count": 1, "excluded_count": 2, "languages": {"python": 1}, "frameworks": ["pyproject.toml"], "services": ["checkout"], "workspace_destroyed": True}})
    monkeypatch.setattr(main, "_resolve_repository_secret", lambda ref: None)
    email = f"repo-test-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    organization_id = None
    project_ids = []
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Repository Org"})
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
        project_response = client.post("/api/v1/projects", headers=headers, json={"name": "Repository Project", "organization_id": str(organization_id)})
        assert project_response.status_code == 201
        project_id = project_response.json()["id"]; project_ids.append(project_id)
        repository = client.post(f"/api/v1/projects/{project_id}/repositories", headers=headers, json={"url": "https://github.com/example/checkout.git", "credentials_secret_ref": "secret://git/checkout"})
        assert repository.status_code == 201 and repository.json()["credentials_configured"] is True
        sync = client.post(f"/api/v1/repositories/{repository.json()['id']}/sync", headers=headers)
        assert sync.status_code == 202 and sync.json()["status"] == "completed" and sync.json()["commit_sha"] == "abc123"
        with SessionLocal() as db:
            snapshot_document = db.scalar(select(KnowledgeDocument).where(KnowledgeDocument.repository_snapshot_id == sync.json()["snapshot_id"]))
            assert snapshot_document and snapshot_document.source_type == "repository_snapshot" and snapshot_document.status == "embedded"
        incident = client.post(f"/api/v1/projects/{project_id}/incidents", headers=headers, json={"title": "checkout pool failure", "fingerprint": f"repo-{uuid4().hex}"})
        assert incident.status_code == 201
        incident_id = incident.json()["id"]
        evidence = client.post(f"/api/v1/incidents/{incident_id}/evidence", headers=headers, json={"source_type": "trace", "source_reference": "pool.py", "content": {"message": "pool failure"}})
        assert evidence.status_code == 201
        context = client.get(f"/api/v1/incidents/{incident_id}/repository-context", headers=headers)
        assert context.status_code == 200 and context.json()["candidates"][0]["path"] == "services/checkout/pool.py"
        plan = client.post(f"/api/v1/incidents/{incident_id}/remediation-plans", headers=headers, json={"title": "Increase pool safety", "summary": "Add guarded pool sizing", "repository_id": repository.json()["id"], "test_strategy": "Run pool tests", "rollback_strategy": "Revert commit", "confidence": 0.75, "evidence_ids": [evidence.json()["id"]]})
        assert plan.status_code == 201 and plan.json()["status"] == "draft"
        assert client.patch(f"/api/v1/remediation-plans/{plan.json()['id']}/status", headers=headers, json={"status": "approved"}).status_code == 200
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


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_repository_cross_project_isolation(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    first_email = f"repo-owner-{uuid4().hex[:8]}@example.com"
    second_email = f"repo-other-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    first_client = TestClient(main.app)
    second_client = TestClient(main.app)
    organization_ids = []
    project_ids = []
    user_ids = []
    try:
        first = first_client.post("/api/v1/auth/register", json={"email": first_email, "password": password, "organization_name": "Repository Owner Org"})
        second = second_client.post("/api/v1/auth/register", json={"email": second_email, "password": password, "organization_name": "Repository Other Org"})
        assert first.status_code == 201 and second.status_code == 201
        first_headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
        second_headers = {"Authorization": f"Bearer {second.json()['access_token']}"}
        with SessionLocal() as db:
            first_user = db.scalar(select(User).where(User.email_normalized == first_email))
            second_user = db.scalar(select(User).where(User.email_normalized == second_email))
            first_org = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == first_user.id))
            second_org = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == second_user.id))
            user_ids.extend([first_user.id, second_user.id])
            organization_ids.extend([first_org, second_org])
        project = first_client.post("/api/v1/projects", headers=first_headers, json={"name": "Private Repository Project", "organization_id": str(first_org)})
        assert project.status_code == 201
        project_id = project.json()["id"]
        project_ids.append(project_id)
        repository = first_client.post(f"/api/v1/projects/{project_id}/repositories", headers=first_headers, json={"url": "https://github.com/example/private.git"})
        assert repository.status_code == 201
        assert second_client.get(f"/api/v1/projects/{project_id}/repositories", headers=second_headers).status_code == 403
        assert second_client.post(f"/api/v1/repositories/{repository.json()['id']}/sync", headers=second_headers).status_code == 403
    finally:
        with SessionLocal() as db:
            for user_id in user_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            for organization_id in organization_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
            db.execute(delete(Project).where(Project.id.in_(project_ids)))
            for user_id in user_ids:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            for organization_id in organization_ids:
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_proposal_approval_requires_review_and_independent_reviewer(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(main, "generate_incident_analysis", lambda context: {"summary": "safe change", "root_cause": "bounded pool", "candidate_paths": ["services/checkout/pool.py"], "patch_diff": "diff --git a/services/checkout/pool.py b/services/checkout/pool.py\n--- a/services/checkout/pool.py\n+++ b/services/checkout/pool.py\n@@\n-old\n+new\n", "rationale": "Bound the pool.", "test_strategy": "Run checkout tests.", "rollback_strategy": "Revert the commit.", "risk": "low", "confidence": 0.9})
    admin_email = f"proposal-admin-{uuid4().hex[:8]}@example.com"
    reviewer_email = f"proposal-reviewer-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    admin_client = TestClient(main.app)
    reviewer_client = TestClient(main.app)
    organization_id = None
    project_ids = []
    user_ids = []
    try:
        registered = admin_client.post("/api/v1/auth/register", json={"email": admin_email, "password": password, "organization_name": "Proposal Approval Org"})
        assert registered.status_code == 201
        admin_headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            admin_user = db.scalar(select(User).where(User.email_normalized == admin_email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == admin_user.id))
            user_ids.append(admin_user.id)
        project = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "Approval Project", "organization_id": str(organization_id)})
        assert project.status_code == 201
        project_id = project.json()["id"]; project_ids.append(project_id)
        with SessionLocal() as db:
            admin_user = db.scalar(select(User).where(User.email_normalized == admin_email))
            repository = Repository(project_id=project_id, connected_by_user_id=admin_user.id, url="https://github.com/example/approval.git", status="synced", last_commit_sha="approval-commit-001")
            db.add(repository); db.flush()
            db.add(RepositorySnapshot(repository_id=repository.id, project_id=project_id, commit_sha="approval-commit-001", status="completed", snapshot_metadata={"files": [{"path": "services/checkout/pool.py"}]}))
            db.commit()
        incident = admin_client.post(f"/api/v1/projects/{project_id}/incidents", headers=admin_headers, json={"title": "Approval incident", "fingerprint": f"approval-{uuid4().hex}"})
        assert incident.status_code == 201
        run = admin_client.post(f"/api/v1/incidents/{incident.json()['id']}/remediation/analyze", headers=admin_headers)
        assert run.status_code == 201
        proposal = admin_client.post(f"/api/v1/analysis-runs/{run.json()['id']}/proposal", headers=admin_headers)
        assert proposal.status_code == 201
        proposal_id = proposal.json()["id"]
        assert admin_client.patch(f"/api/v1/remediation-proposals/{proposal_id}/status", headers=admin_headers, json={"status": "approved"}).status_code == 403
        assert admin_client.patch(f"/api/v1/remediation-proposals/{proposal_id}/status", headers=admin_headers, json={"status": "review"}).status_code == 200
        with SessionLocal() as db:
            reviewer = User(email=reviewer_email, email_normalized=reviewer_email, password_hash=main.password_hash.hash(password), is_verified=True)
            db.add(reviewer); db.flush()
            db.add(ProjectMember(project_id=project_id, user_id=reviewer.id, role="reviewer"))
            user_ids.append(reviewer.id)
            db.commit()
        login = reviewer_client.post("/api/v1/auth/login", json={"email": reviewer_email, "password": password})
        assert login.status_code == 200
        reviewer_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        approved = reviewer_client.patch(f"/api/v1/remediation-proposals/{proposal_id}/status", headers=reviewer_headers, json={"status": "approved"})
        assert approved.status_code == 200 and len(approved.json()["approval_digest"]) == 64
        approval_digest = approved.json()["approval_digest"]
        with SessionLocal() as db:
            stored_proposal = db.get(RemediationProposal, proposal_id)
            stored_proposal.approval_digest = "tampered"
            db.commit()
        assert admin_client.post(f"/api/v1/remediation-proposals/{proposal_id}/execute", headers=admin_headers, json={"test_profile": "python_compile", "timeout_seconds": 30}).status_code == 409
        with SessionLocal() as db:
            stored_proposal = db.get(RemediationProposal, proposal_id)
            stored_proposal.approval_digest = approval_digest
            db.commit()
        monkeypatch.setattr(main, "run_validation", lambda *args, **kwargs: {"status": "passed", "exit_code": 0, "stdout": "PASS", "stderr": "", "command": "python_compile", "workspace_metadata": {"workspace_destroyed": True}})
        execution = admin_client.post(f"/api/v1/remediation-proposals/{proposal_id}/execute", headers=admin_headers, json={"test_profile": "python_compile", "timeout_seconds": 30})
        assert execution.status_code == 201 and execution.json()["status"] == "passed"
        execution_detail = admin_client.get(f"/api/v1/remediation-executions/{execution.json()['id']}", headers=admin_headers)
        assert execution_detail.status_code == 200 and execution_detail.json()["workspace_metadata"]["workspace_destroyed"] is True
        detail = reviewer_client.get(f"/api/v1/remediation-proposals/{proposal_id}", headers=reviewer_headers)
        assert detail.status_code == 200 and detail.json()["approved_by_user_id"] == login.json()["user"]["id"]
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)).all())
            assert "remediation.execution.completed" in actions
    finally:
        with SessionLocal() as db:
            for user_id in user_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
            db.execute(delete(Project).where(Project.id.in_(project_ids)))
            for user_id in user_ids:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            if organization_id:
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_recovery_verification_and_read_only_replay(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    email = f"recovery-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    organization_id = None
    project_id = None
    incident_id = None
    user_id = None
    try:
        registered = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "organization_name": "Recovery Org"},
        )
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            user_id = user.id
            organization_id = db.scalar(
                select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id)
            )
        created_project = client.post(
            "/api/v1/projects",
            headers=headers,
            json={"name": "Recovery Project", "organization_id": str(organization_id)},
        )
        assert created_project.status_code == 201
        project_id = created_project.json()["id"]
        created_incident = client.post(
            f"/api/v1/projects/{project_id}/incidents",
            headers=headers,
            json={"title": "Recovery validation incident", "fingerprint": f"recovery-{uuid4().hex}"},
        )
        assert created_incident.status_code == 201
        incident_id = created_incident.json()["id"]
        with SessionLocal() as db:
            execution = RemediationExecution(
                project_id=project_id,
                incident_id=incident_id,
                status="passed",
                command="python_compile",
                exit_code=0,
                stdout="PASS",
                stderr="",
                workspace_metadata={"workspace_destroyed": True},
                executed_by_user_id=user_id,
            )
            db.add(execution)
            db.commit()
            execution_id = str(execution.id)

        recovery_payload = {"idempotency_key": f"recovery-{uuid4().hex}", "execution_id": execution_id}
        verified = client.post(
            f"/api/v1/incidents/{incident_id}/recovery/verify",
            headers=headers,
            json=recovery_payload,
        )
        assert verified.status_code == 201
        assert verified.json()["status"] == "passed"
        assert verified.json()["result"]["ready_for_resolution"] is True
        repeated_verification = client.post(
            f"/api/v1/incidents/{incident_id}/recovery/verify",
            headers=headers,
            json=recovery_payload,
        )
        assert repeated_verification.status_code == 201
        assert repeated_verification.json()["idempotent_replay"] is True

        replay_payload = {"idempotency_key": f"replay-{uuid4().hex}"}
        replayed = client.post(
            f"/api/v1/incidents/{incident_id}/replay",
            headers=headers,
            json=replay_payload,
        )
        assert replayed.status_code == 201
        assert replayed.json()["status"] == "passed"
        assert replayed.json()["read_only"] is True
        repeated_replay = client.post(
            f"/api/v1/incidents/{incident_id}/replay",
            headers=headers,
            json=replay_payload,
        )
        assert repeated_replay.status_code == 201
        assert repeated_replay.json()["idempotent_replay"] is True
        recovery_detail = client.get(
            f"/api/v1/recovery-runs/{verified.json()['id']}", headers=headers
        )
        assert recovery_detail.status_code == 200
        replay_detail = client.get(
            f"/api/v1/replay-runs/{replayed.json()['id']}", headers=headers
        )
        assert replay_detail.status_code == 200
        assert replay_detail.json()["source_snapshot"]["incident"]["id"] == incident_id
        evaluation_payload = {
            "replay_run_id": replayed.json()["id"],
            "status": "accepted",
            "summary": "Validation and read-only replay passed.",
            "scores": {"recovery": 1.0, "replay": 1.0},
        }
        evaluation = client.post(
            f"/api/v1/recovery-runs/{verified.json()['id']}/evaluate",
            headers=headers,
            json=evaluation_payload,
        )
        assert evaluation.status_code == 200
        assert evaluation.json()["status"] == "accepted"
        repeated_evaluation = client.post(
            f"/api/v1/recovery-runs/{verified.json()['id']}/evaluate",
            headers=headers,
            json=evaluation_payload,
        )
        assert repeated_evaluation.status_code == 200
        assert repeated_evaluation.json()["idempotent_replay"] is True
        evaluation_detail = client.get(
            f"/api/v1/recovery-runs/{verified.json()['id']}/evaluation", headers=headers
        )
        assert evaluation_detail.status_code == 200
        finalized = client.post(
            f"/api/v1/incidents/{incident_id}/recovery/finalize",
            headers=headers,
            json={"recovery_run_id": verified.json()["id"]},
        )
        assert finalized.status_code == 200
        assert finalized.json()["status"] == "resolved"
        incident_detail = client.get(f"/api/v1/incidents/{incident_id}", headers=headers)
        assert incident_detail.status_code == 200
        assert incident_detail.json()["status"] == "resolved"
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)).all())
            assert "incident.recovery.verification_completed" in actions
            assert "incident.replay.completed" in actions
            assert "incident.recovery.evaluated" in actions
            assert "incident.recovery.finalized" in actions
    finally:
        with SessionLocal() as db:
            if user_id:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            if user_id:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_recovery_failure_and_timeout_do_not_allow_finalization():
    email = f"recovery-failure-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    organization_id = None
    user_id = None
    project_id = None
    incident_id = None
    try:
        registered = client.post(
            "/api/v1/auth/register",
            json={"email": email, "password": password, "organization_name": "Recovery Failure Org"},
        )
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            user_id = user.id
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
        project_response = client.post(
            "/api/v1/projects",
            headers=headers,
            json={"name": "Recovery Failure Project", "organization_id": str(organization_id)},
        )
        assert project_response.status_code == 201
        project_id = project_response.json()["id"]
        incident_response = client.post(
            f"/api/v1/projects/{project_id}/incidents",
            headers=headers,
            json={"title": "Failed recovery incident", "fingerprint": f"failure-{uuid4().hex}"},
        )
        assert incident_response.status_code == 201
        incident_id = incident_response.json()["id"]
        with SessionLocal() as db:
            failed = RemediationExecution(project_id=project_id, incident_id=incident_id, status="failed", command="python_pytest", exit_code=1, stdout="FAIL", stderr="assertion failed", workspace_metadata={"workspace_destroyed": True})
            timed_out = RemediationExecution(project_id=project_id, incident_id=incident_id, status="failed", command="node_test", exit_code=None, stdout="", stderr="timeout", workspace_metadata={"timed_out": True, "workspace_destroyed": True})
            db.add_all([failed, timed_out])
            db.commit()
            failed_id, timeout_id = str(failed.id), str(timed_out.id)
        failed_recovery = client.post(
            f"/api/v1/incidents/{incident_id}/recovery/verify",
            headers=headers,
            json={"idempotency_key": f"failed-{uuid4().hex}", "execution_id": failed_id},
        )
        assert failed_recovery.status_code == 201
        assert failed_recovery.json()["status"] == "failed"
        assert failed_recovery.json()["result"]["ready_for_resolution"] is False
        timeout_recovery = client.post(
            f"/api/v1/incidents/{incident_id}/recovery/verify",
            headers=headers,
            json={"idempotency_key": f"timeout-{uuid4().hex}", "execution_id": timeout_id},
        )
        assert timeout_recovery.status_code == 201
        assert timeout_recovery.json()["status"] == "failed"
        assert client.post(
            f"/api/v1/incidents/{incident_id}/recovery/finalize",
            headers=headers,
            json={"recovery_run_id": failed_recovery.json()["id"]},
        ).status_code == 409
        assert client.get(f"/api/v1/incidents/{incident_id}", headers=headers).json()["status"] == "open"
    finally:
        with SessionLocal() as db:
            if user_id:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            if user_id:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_recovery_and_replay_are_isolated_across_projects():
    password = "CorrectHorseBattery12!"
    first_email = f"recovery-isolation-one-{uuid4().hex[:8]}@example.com"
    second_email = f"recovery-isolation-two-{uuid4().hex[:8]}@example.com"
    first_client = TestClient(main.app)
    second_client = TestClient(main.app)
    organization_ids = []
    user_ids = []
    project_ids = []
    try:
        first = first_client.post("/api/v1/auth/register", json={"email": first_email, "password": password, "organization_name": "Recovery Isolation One"})
        second = second_client.post("/api/v1/auth/register", json={"email": second_email, "password": password, "organization_name": "Recovery Isolation Two"})
        assert first.status_code == 201 and second.status_code == 201
        first_headers = {"Authorization": f"Bearer {first.json()['access_token']}"}
        second_headers = {"Authorization": f"Bearer {second.json()['access_token']}"}
        with SessionLocal() as db:
            first_user = db.scalar(select(User).where(User.email_normalized == first_email))
            second_user = db.scalar(select(User).where(User.email_normalized == second_email))
            user_ids.extend([first_user.id, second_user.id])
            first_org = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == first_user.id))
            second_org = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == second_user.id))
            organization_ids.extend([first_org, second_org])
        first_project = first_client.post("/api/v1/projects", headers=first_headers, json={"name": "Isolation One", "organization_id": str(first_org)})
        second_project = second_client.post("/api/v1/projects", headers=second_headers, json={"name": "Isolation Two", "organization_id": str(second_org)})
        assert first_project.status_code == 201 and second_project.status_code == 201
        first_project_id, second_project_id = first_project.json()["id"], second_project.json()["id"]
        project_ids.extend([first_project_id, second_project_id])
        first_incident = first_client.post(f"/api/v1/projects/{first_project_id}/incidents", headers=first_headers, json={"title": "Private incident one", "fingerprint": f"private-one-{uuid4().hex}"})
        second_incident = second_client.post(f"/api/v1/projects/{second_project_id}/incidents", headers=second_headers, json={"title": "Private incident two", "fingerprint": f"private-two-{uuid4().hex}"})
        assert first_incident.status_code == 201 and second_incident.status_code == 201
        assert first_client.get(f"/api/v1/incidents/{second_incident.json()['id']}", headers=first_headers).status_code == 403
        assert first_client.post(f"/api/v1/incidents/{second_incident.json()['id']}/replay", headers=first_headers, json={"idempotency_key": f"cross-{uuid4().hex}"}).status_code == 403
        with SessionLocal() as db:
            foreign_execution = RemediationExecution(project_id=second_project_id, incident_id=second_incident.json()["id"], status="passed", exit_code=0, command="python_compile", workspace_metadata={"workspace_destroyed": True})
            db.add(foreign_execution)
            db.commit()
            foreign_execution_id = str(foreign_execution.id)
        assert first_client.post(
            f"/api/v1/incidents/{first_incident.json()['id']}/recovery/verify",
            headers=first_headers,
            json={"idempotency_key": f"cross-recovery-{uuid4().hex}", "execution_id": foreign_execution_id},
        ).status_code == 404
    finally:
        with SessionLocal() as db:
            for user_id in user_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            for organization_id in organization_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
            for user_id in user_ids:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            for organization_id in organization_ids:
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_day7_email_verification_password_reset_and_session_management(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    email = f"day7-identity-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    new_password = "NewCorrectHorseBattery34!"
    client = TestClient(main.app)
    organization_id = None
    user_id = None
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Day 7 Identity Org"})
        assert registered.status_code == 201
        access_token = registered.json()["access_token"]
        headers = {"Authorization": f"Bearer {access_token}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            user_id = user.id
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
        monkeypatch.setattr(main.settings, "require_email_verification", True)
        blocked = client.post("/api/v1/auth/login", json={"email": email, "password": password})
        assert blocked.status_code == 403
        monkeypatch.setattr(main.settings, "require_email_verification", False)
        verification_request = client.post("/api/v1/auth/email-verification/request", json={"email": email})
        assert verification_request.status_code == 200
        verification_token = verification_request.json()["verification_token"]
        assert verification_token
        verified = client.post("/api/v1/auth/email-verification/confirm", json={"token": verification_token})
        assert verified.status_code == 200 and verified.json()["status"] == "verified"
        assert client.post("/api/v1/auth/email-verification/confirm", json={"token": verification_token}).status_code == 400
        reset_request = client.post("/api/v1/auth/password-reset/request", json={"email": email})
        assert reset_request.status_code == 200
        reset_token = reset_request.json()["reset_token"]
        assert reset_token
        reset = client.post("/api/v1/auth/password-reset/confirm", json={"token": reset_token, "new_password": new_password})
        assert reset.status_code == 200 and reset.json()["sessions_revoked"] is True
        assert client.post("/api/v1/auth/password-reset/confirm", json={"token": reset_token, "new_password": password}).status_code == 400
        login = client.post("/api/v1/auth/login", json={"email": email, "password": new_password})
        assert login.status_code == 200
        current_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        sessions = client.get("/api/v1/auth/sessions", headers=current_headers)
        assert sessions.status_code == 200 and sessions.json()["sessions"]
        active_session = next(item for item in sessions.json()["sessions"] if item["active"])
        revoked = client.delete(f"/api/v1/auth/sessions/{active_session['id']}", headers=current_headers)
        assert revoked.status_code == 200 and revoked.json()["status"] == "session_revoked"
        # Revoking the session bound to the access token must invalidate that
        # token immediately; a session-management endpoint must not leave a
        # revoked session usable until the JWT expires.
        listed = client.get("/api/v1/auth/sessions", headers=current_headers)
        assert listed.status_code == 401
    finally:
        with SessionLocal() as db:
            if user_id:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            if user_id:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_day7_mfa_totp_recovery_codes_and_disable(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    email = f"day7-mfa-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    login_client = TestClient(main.app)
    organization_id = None
    user_id = None
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Day 7 MFA Org"})
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        setup = client.post("/api/v1/auth/mfa/setup", headers=headers)
        assert setup.status_code == 200
        secret = setup.json()["secret"]
        assert setup.json()["otpauth_uri"].startswith("otpauth://totp/")
        enabled = client.post("/api/v1/auth/mfa/enable", headers=headers, json={"code": main._totp_code(secret)})
        assert enabled.status_code == 200
        recovery_codes = enabled.json()["recovery_codes"]
        assert len(recovery_codes) == 10
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            user_id = user.id
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
            assert user.mfa_enabled is True
            assert user.mfa_secret_encrypted != secret
            assert recovery_codes[0] not in user.mfa_recovery_codes

        mfa_login = login_client.post("/api/v1/auth/login", json={"email": email, "password": password})
        assert mfa_login.status_code == 200 and mfa_login.json()["mfa_required"] is True
        assert "access_token" not in mfa_login.json()
        challenge = mfa_login.json()["mfa_token"]
        assert login_client.post("/api/v1/auth/mfa/verify", json={"mfa_token": challenge, "code": "000000"}).status_code == 401
        verified = login_client.post("/api/v1/auth/mfa/verify", json={"mfa_token": challenge, "code": main._totp_code(secret)})
        assert verified.status_code == 200 and verified.json()["mfa_verified"] is True
        authenticated_headers = {"Authorization": f"Bearer {verified.json()['access_token']}"}
        assert login_client.get("/api/v1/auth/me", headers=authenticated_headers).status_code == 200

        recovery_client = TestClient(main.app)
        recovery_login = recovery_client.post("/api/v1/auth/login", json={"email": email, "password": password})
        recovery_verified = recovery_client.post("/api/v1/auth/mfa/verify", json={"mfa_token": recovery_login.json()["mfa_token"], "recovery_code": recovery_codes[0]})
        assert recovery_verified.status_code == 200 and recovery_verified.json()["mfa_verified"] is True
        assert recovery_client.post("/api/v1/auth/mfa/verify", json={"mfa_token": recovery_login.json()["mfa_token"], "recovery_code": recovery_codes[0]}).status_code == 401

        disabled = recovery_client.post("/api/v1/auth/mfa/disable", headers={"Authorization": f"Bearer {recovery_verified.json()['access_token']}"}, json={"code": main._totp_code(secret)})
        assert disabled.status_code == 200 and disabled.json()["sessions_revoked"] is True
        plain_login = TestClient(main.app).post("/api/v1/auth/login", json={"email": email, "password": password})
        assert plain_login.status_code == 200 and "mfa_required" not in plain_login.json()
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.actor_user_id == user_id)).all())
            assert {"auth.mfa.enabled", "auth.login.mfa_required", "auth.mfa.failure", "auth.mfa.disabled"}.issubset(actions)
    finally:
        with SessionLocal() as db:
            if user_id:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            if user_id:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_day7_oidc_authorization_code_linking_and_state_replay(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(main.settings, "oidc_enabled", True)
    monkeypatch.setattr(main.settings, "oidc_issuer_url", "https://issuer.example.com")
    monkeypatch.setattr(main.settings, "oidc_client_id", "sentinelforge-client")
    monkeypatch.setattr(main.settings, "oidc_client_secret", "oidc-client-secret")
    monkeypatch.setattr(main.settings, "oidc_auto_provision", True)
    monkeypatch.setattr(main.settings, "oidc_redirect_uri", None)
    monkeypatch.setattr(main, "_oidc_discovery", lambda: {"authorization_endpoint": "https://issuer.example.com/authorize", "token_endpoint": "https://issuer.example.com/token", "jwks_uri": "https://issuer.example.com/jwks"})
    monkeypatch.setattr(main, "_oidc_claims", lambda discovery, id_token: {"sub": "oidc-subject-001", "nonce": "nonce-value", "email": "oidc-user@example.com", "email_verified": True})
    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"id_token": "opaque-test-id-token", "access_token": "provider-access-token"}

    monkeypatch.setattr(main.httpx, "post", lambda *args, **kwargs: FakeResponse())
    oidc_values = iter(["state-value", "nonce-value"])
    original_token_urlsafe = main.secrets.token_urlsafe
    def deterministic_token_urlsafe(length):
        if length == 32:
            try:
                return next(oidc_values)
            except StopIteration:
                pass
        return original_token_urlsafe(length)
    monkeypatch.setattr(main.secrets, "token_urlsafe", deterministic_token_urlsafe)
    client = TestClient(main.app)
    user_id = None
    organization_id = None
    try:
        authorize = client.get("/api/v1/auth/oidc/oidc/authorize", follow_redirects=False)
        assert authorize.status_code == 307
        location = urlparse(authorize.headers["location"])
        assert location.netloc == "issuer.example.com"
        params = parse_qs(location.query)
        assert params["client_id"] == ["sentinelforge-client"]
        callback = client.get("/api/v1/auth/oidc/oidc/callback", params={"code": "authorization-code", "state": params["state"][0]})
        assert callback.status_code == 200
        assert callback.json()["user"]["email"] == "oidc-user@example.com"
        assert callback.json()["access_token"]
        assert client.cookies.get("sentinelforge_refresh")
        replay = client.get("/api/v1/auth/oidc/oidc/callback", params={"code": "authorization-code", "state": params["state"][0]})
        assert replay.status_code == 400
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == "oidc-user@example.com"))
            user_id = user.id
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
            identity = db.scalar(select(ExternalIdentity).where(ExternalIdentity.provider == "oidc", ExternalIdentity.subject == "oidc-subject-001"))
            assert identity and identity.user_id == user.id
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.actor_user_id == user.id)).all())
            assert {"auth.oidc.provisioned", "auth.oidc.login.success"}.issubset(actions)
    finally:
        with SessionLocal() as db:
            db.execute(delete(OidcLoginState).where(OidcLoginState.provider == "oidc", OidcLoginState.state_hash == main.hashlib.sha256(b"state-value").hexdigest()))
            if user_id:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            if user_id:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_day9_project_scoped_rag_ingestion_and_search(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(main, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(rag_service, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(main.settings, "rag_enabled", True)
    password = "CorrectHorseBattery12!"
    admin_email = f"day9-rag-admin-{uuid4().hex[:8]}@example.com"
    other_email = f"day9-rag-other-{uuid4().hex[:8]}@example.com"
    admin_client = TestClient(main.app)
    other_client = TestClient(main.app)
    user_ids = []
    organization_ids = []
    try:
        admin = admin_client.post("/api/v1/auth/register", json={"email": admin_email, "password": password, "organization_name": "RAG Org"})
        other = other_client.post("/api/v1/auth/register", json={"email": other_email, "password": password, "organization_name": "Other RAG Org"})
        assert admin.status_code == 201 and other.status_code == 201
        admin_headers = {"Authorization": f"Bearer {admin.json()['access_token']}"}
        other_headers = {"Authorization": f"Bearer {other.json()['access_token']}"}
        project = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "RAG Project"})
        assert project.status_code == 201
        project_id = project.json()["id"]
        ingested = admin_client.post(f"/api/v1/projects/{project_id}/knowledge/documents", headers=admin_headers, json={"source_type": "runbook", "source_reference": "ops/database.md", "title": "Database runbook", "content": "Pool exhaustion recovery. api_key=must-not-be-stored"})
        assert ingested.status_code == 201 and ingested.json()["status"] == "embedded"
        search = admin_client.post(f"/api/v1/projects/{project_id}/knowledge/search", headers=admin_headers, json={"query": "pool exhaustion"})
        assert search.status_code == 200 and len(search.json()["results"]) == 1
        assert "must-not-be-stored" not in search.json()["results"][0]["content"]
        assert "[REDACTED]" in search.json()["results"][0]["content"]
        assert other_client.post(f"/api/v1/projects/{project_id}/knowledge/search", headers=other_headers, json={"query": "pool exhaustion"}).status_code == 403
        with SessionLocal() as db:
            admin_user = db.scalar(select(User).where(User.email_normalized == admin_email))
            other_user = db.scalar(select(User).where(User.email_normalized == other_email))
            user_ids = [admin_user.id, other_user.id]
            organization_ids = [m.organization_id for m in admin_user.memberships] + [m.organization_id for m in other_user.memberships]
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.actor_user_id == admin_user.id)).all())
            assert {"knowledge.document.ingested", "knowledge.search.completed"}.issubset(actions)
    finally:
        with SessionLocal() as db:
            for user_id in user_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            for organization_id in organization_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
                db.execute(delete(Project).where(Project.organization_id == organization_id))
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            for user_id in user_ids:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_day9_full_incident_to_recovery_workflow(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(main.settings, "rag_enabled", True)
    monkeypatch.setattr(main, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(rag_service, "embed_text", lambda value, settings: [0.1] * 768)
    monkeypatch.setattr(main, "sync_repository", lambda *args, **kwargs: {"commit_sha": "e2e-commit-001", "metadata": {"files": [{"path": "services/checkout/pool.py", "language": "python"}], "file_count": 1, "services": ["checkout"]}})
    monkeypatch.setattr(main, "_resolve_repository_secret", lambda ref: None)
    monkeypatch.setattr(main, "generate_incident_analysis", lambda context: {"summary": "safe change", "root_cause": "bounded pool", "candidate_paths": ["services/checkout/pool.py"], "patch_diff": "diff --git a/services/checkout/pool.py b/services/checkout/pool.py\n--- a/services/checkout/pool.py\n+++ b/services/checkout/pool.py\n@@\n-old\n+new\n", "rationale": "Bound the pool.", "test_strategy": "Run checkout tests.", "rollback_strategy": "Revert the commit.", "risk": "low", "confidence": 0.9, "source_citations": []})
    monkeypatch.setattr(main, "run_validation", lambda *args, **kwargs: {"status": "passed", "exit_code": 0, "stdout": "PASS", "stderr": "", "command": "python_compile", "workspace_metadata": {"workspace_destroyed": True}})
    password = "CorrectHorseBattery12!"
    admin_email = f"day9-e2e-admin-{uuid4().hex[:8]}@example.com"
    reviewer_email = f"day9-e2e-reviewer-{uuid4().hex[:8]}@example.com"
    admin_client, reviewer_client = TestClient(main.app), TestClient(main.app)
    organization_id = None
    project_ids = []
    user_ids = []
    try:
        registered = admin_client.post("/api/v1/auth/register", json={"email": admin_email, "password": password, "organization_name": "Day 9 E2E Org"})
        assert registered.status_code == 201
        admin_headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            admin_user = db.scalar(select(User).where(User.email_normalized == admin_email))
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == admin_user.id))
            user_ids.append(admin_user.id)
            reviewer = User(email=reviewer_email, email_normalized=reviewer_email, password_hash=main.password_hash.hash(password), is_verified=True)
            db.add(reviewer); db.flush(); user_ids.append(reviewer.id)
            db.commit()
        project = admin_client.post("/api/v1/projects", headers=admin_headers, json={"name": "Day 9 E2E Project", "organization_id": str(organization_id)})
        assert project.status_code == 201
        project_id = project.json()["id"]; project_ids.append(project_id)
        with SessionLocal() as db:
            membership = db.scalar(select(ProjectMember).where(ProjectMember.user_id == user_ids[1]))
            if membership:
                db.delete(membership)
            db.add(ProjectMember(project_id=project_id, user_id=user_ids[1], role="reviewer"))
            db.commit()
        repository = admin_client.post(f"/api/v1/projects/{project_id}/repositories", headers=admin_headers, json={"url": "https://github.com/example/day9-e2e.git"})
        assert repository.status_code == 201
        sync = admin_client.post(f"/api/v1/repositories/{repository.json()['id']}/sync", headers=admin_headers)
        assert sync.status_code == 202 and sync.json()["status"] == "completed"
        incident = admin_client.post(f"/api/v1/projects/{project_id}/incidents", headers=admin_headers, json={"title": "Checkout pool failure", "fingerprint": f"e2e-{uuid4().hex}"})
        assert incident.status_code == 201
        incident_id = incident.json()["id"]
        evidence = admin_client.post(f"/api/v1/incidents/{incident_id}/evidence", headers=admin_headers, json={"source_type": "trace", "source_reference": "pool.py", "content": {"message": "pool failure"}})
        assert evidence.status_code == 201
        assert admin_client.post(f"/api/v1/incidents/{incident_id}/notes", headers=admin_headers, json={"body": "Reviewed the pool trace."}).status_code == 201
        run = admin_client.post(f"/api/v1/incidents/{incident_id}/remediation/analyze", headers=admin_headers)
        assert run.status_code == 201 and run.json()["status"] == "completed"
        proposal = admin_client.post(f"/api/v1/analysis-runs/{run.json()['id']}/proposal", headers=admin_headers)
        assert proposal.status_code == 201
        proposal_id = proposal.json()["id"]
        assert admin_client.patch(f"/api/v1/remediation-proposals/{proposal_id}/status", headers=admin_headers, json={"status": "review"}).status_code == 200
        reviewer_login = reviewer_client.post("/api/v1/auth/login", json={"email": reviewer_email, "password": password})
        assert reviewer_login.status_code == 200
        reviewer_headers = {"Authorization": f"Bearer {reviewer_login.json()['access_token']}"}
        approved = reviewer_client.patch(f"/api/v1/remediation-proposals/{proposal_id}/status", headers=reviewer_headers, json={"status": "approved"})
        assert approved.status_code == 200
        execution = admin_client.post(f"/api/v1/remediation-proposals/{proposal_id}/execute", headers=admin_headers, json={"test_profile": "python_compile", "timeout_seconds": 30})
        assert execution.status_code == 201 and execution.json()["status"] == "passed"
        recovery = admin_client.post(f"/api/v1/incidents/{incident_id}/recovery/verify", headers=admin_headers, json={"idempotency_key": f"e2e-recovery-{uuid4().hex}", "execution_id": execution.json()["id"]})
        assert recovery.status_code == 201 and recovery.json()["status"] == "passed"
        replay = admin_client.post(f"/api/v1/incidents/{incident_id}/replay", headers=admin_headers, json={"idempotency_key": f"e2e-replay-{uuid4().hex}"})
        assert replay.status_code == 201 and replay.json()["read_only"] is True
        evaluation = reviewer_client.post(f"/api/v1/recovery-runs/{recovery.json()['id']}/evaluate", headers=reviewer_headers, json={"replay_run_id": replay.json()["id"], "status": "accepted", "summary": "E2E validation passed", "scores": {"recovery": 1, "replay": 1}})
        assert evaluation.status_code == 200
        finalized = reviewer_client.post(f"/api/v1/incidents/{incident_id}/recovery/finalize", headers=reviewer_headers, json={"recovery_run_id": recovery.json()["id"]})
        assert finalized.status_code == 200 and finalized.json()["status"] == "resolved"
    finally:
        with SessionLocal() as db:
            for user_id in user_ids:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
            db.execute(delete(Project).where(Project.id.in_(project_ids)))
            for user_id in user_ids:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            if organization_id:
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            db.commit()


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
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


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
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


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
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


@pytest.mark.skipif(_skip_db_test(), reason="PostgreSQL is not available")
def test_async_analysis_is_durable_and_worker_completes(monkeypatch):
    monkeypatch.setattr(main, "_rate_limit", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        process_analysis_jobs,
        "get_settings",
        lambda: Settings(app_env="test", jwt_secret="x" * 48, rag_enabled=True, rag_async_ingestion=True),
    )
    monkeypatch.setattr(
        process_analysis_jobs,
        "search_knowledge_chunks",
        lambda *args, **kwargs: [{"chunk_id": "chunk-1", "document_id": "doc-1", "content": "pool evidence"}],
    )
    monkeypatch.setattr(
        process_analysis_jobs,
        "generate_incident_analysis",
        lambda context: {"summary": "safe analysis", "root_cause": "pool exhaustion", "source_citations": ["chunk-1"]},
    )
    email = f"async-analysis-{uuid4().hex[:8]}@example.com"
    password = "CorrectHorseBattery12!"
    client = TestClient(main.app)
    organization_id = None
    project_id = None
    user_id = None
    try:
        registered = client.post("/api/v1/auth/register", json={"email": email, "password": password, "organization_name": "Async Analysis Org"})
        assert registered.status_code == 201
        headers = {"Authorization": f"Bearer {registered.json()['access_token']}"}
        with SessionLocal() as db:
            user = db.scalar(select(User).where(User.email_normalized == email))
            user_id = user.id
            organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
        project = client.post("/api/v1/projects", headers=headers, json={"name": "Async Analysis Project"})
        assert project.status_code == 201
        project_id = project.json()["id"]
        incident = client.post(
            f"/api/v1/projects/{project_id}/incidents",
            headers=headers,
            json={"title": "Pool exhaustion", "severity": "error", "fingerprint": f"async-{uuid4().hex}"},
        )
        assert incident.status_code == 201
        queued = client.post(f"/api/v1/incidents/{incident.json()['id']}/remediation/analyze/async", headers=headers)
        assert queued.status_code == 202
        assert queued.json()["status"] == "queued"
        run_id = queued.json()["id"]
        with SessionLocal() as db:
            run = db.get(AnalysisRun, run_id)
            assert run is not None and run.status == "queued" and run.input_context is not None
        assert process_analysis_jobs.process_analysis_run(run_id) == "completed"
        completed = client.get(f"/api/v1/analysis-runs/{run_id}", headers=headers)
        assert completed.status_code == 200
        assert completed.json()["status"] == "completed"
        assert completed.json()["result"]["source_citations"] == ["chunk-1"]
        with SessionLocal() as db:
            actions = set(db.scalars(select(AuditEvent.action).where(AuditEvent.organization_id == organization_id)).all())
            assert {"remediation.analysis.queued", "remediation.analysis.completed"}.issubset(actions)
    finally:
        with SessionLocal() as db:
            if user_id:
                db.execute(delete(AuditEvent).where(AuditEvent.actor_user_id == user_id))
            if organization_id:
                db.execute(delete(AuditEvent).where(AuditEvent.organization_id == organization_id))
            if project_id:
                db.execute(delete(Project).where(Project.id == project_id))
            if organization_id:
                organization = db.get(Organization, organization_id)
                if organization:
                    db.delete(organization)
            if user_id:
                user = db.get(User, user_id)
                if user:
                    db.delete(user)
            db.commit()
