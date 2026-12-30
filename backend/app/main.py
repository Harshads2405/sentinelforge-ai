from datetime import datetime, timedelta, timezone
import base64
import hashlib
import hmac
import secrets
import logging
import json
import re
import os
import struct
import time
from pathlib import Path
from urllib.parse import quote, urlencode
from uuid import uuid4
import httpx
import jwt
import redis
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Cookie, Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel, Field
from pwdlib import PasswordHash
from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from .config import get_settings
from .db import get_db
from .models import AccountToken, AnalysisRun, ApiKey, AuditEvent, EvaluationResult, EvidenceItem, ExternalIdentity, Incident, IncidentEvent, InvestigationAssignment, InvestigationNote, KnowledgeChunk, KnowledgeDocument, KnowledgeIngestionJob, OidcLoginState, Organization, OrganizationMember, Project, ProjectMember, RecoveryCheck, RecoveryRun, RefreshToken, RemediationExecution, RemediationPlan, RemediationProposal, ReplayRun, Repository, RepositoryFile, RepositorySnapshot, Role, Service, TelemetryEvent, TimelineEntry, User
from .analysis_service import build_incident_context, generate_incident_analysis, redact
from .execution_service import ValidationExecutionError, allowed_test_profiles, run_validation
from .recovery_service import build_replay_snapshot, verify_validation_execution
from .repository_indexer import RepositorySyncError, sync_repository
from .email_service import EmailDeliveryError, send_password_reset_email, send_verification_email
from .rag_service import EmbeddingProviderError, content_hash, embed_text, ingest_knowledge_source, search_knowledge_chunks, split_document

try:
    from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
    REQUEST_COUNT = Counter("sentinelforge_http_requests_total", "HTTP requests", ["method", "path", "status"])
    REQUEST_LATENCY = Histogram("sentinelforge_http_request_duration_seconds", "HTTP request latency", ["method", "path"])
    AUTH_EVENTS = Counter("sentinelforge_auth_events_total", "Authentication events", ["action", "outcome"])
    TELEMETRY_EVENTS = Counter("sentinelforge_telemetry_events_total", "Telemetry ingestion events", ["event_type", "outcome"])
    INCIDENT_EVENTS = Counter("sentinelforge_incident_events_total", "Incident lifecycle events", ["action", "outcome"])
    DEPENDENCY_ERRORS = Counter("sentinelforge_dependency_errors_total", "External dependency failures", ["dependency", "operation"])
except ImportError:  # Dependency is installed in production from requirements.txt.
    CONTENT_TYPE_LATEST = "text/plain; version=0.0.4"
    REQUEST_COUNT = None
    REQUEST_LATENCY = None
    AUTH_EVENTS = None
    TELEMETRY_EVENTS = None
    INCIDENT_EVENTS = None
    DEPENDENCY_ERRORS = None
    def generate_latest():
        return b"# prometheus_client is not installed\n"

try:
    from opentelemetry import trace
    from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
except ImportError:  # Keep local development/test startup usable before dependency installation.
    trace = None
    FastAPIInstrumentor = None

settings = get_settings()
password_hash = PasswordHash.recommended()
_local_rate_limits: dict[str, tuple[int, datetime]] = {}
class JsonFormatter(logging.Formatter):
    def format(self, record):
        return json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "level": record.levelname, "logger": record.name, "message": record.getMessage()})

_handler = logging.StreamHandler()
_handler.setFormatter(JsonFormatter())
logging.basicConfig(level=logging.INFO, handlers=[_handler], force=True)
logger = logging.getLogger("sentinelforge.api")
app = FastAPI(title="SentinelForge AI API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[settings.frontend_origin],
    allow_origin_regex=settings.frontend_origin_regex or None,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def _metric(counter, *labels) -> None:
    if counter:
        counter.labels(*labels).inc()

def _current_trace_id() -> str | None:
    if not trace:
        return None
    span_context = trace.get_current_span().get_span_context()
    return format(span_context.trace_id, "032x") if span_context.is_valid else None

@app.middleware("http")
async def request_id_middleware(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or str(uuid4())
    request.state.request_id = request_id
    started = time.perf_counter()
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit() and int(content_length) > settings.max_request_bytes:
        response = JSONResponse(status_code=413, content={"detail": "Request body exceeds the configured limit"})
        response.headers["x-request-id"] = request_id
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        return response
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("request_failed", extra={"request_id": request_id})
        raise
    finally:
        elapsed = time.perf_counter() - started
        path = request.url.path
        if REQUEST_LATENCY:
            REQUEST_LATENCY.labels(request.method, path).observe(elapsed)
        if 'response' in locals() and REQUEST_COUNT:
            REQUEST_COUNT.labels(request.method, path, str(response.status_code)).inc()
        logger.info(json.dumps({"event": "http_request", "request_id": request_id, "trace_id": _current_trace_id(), "method": request.method, "path": path, "status": response.status_code if 'response' in locals() else 500, "duration_ms": round(elapsed * 1000, 2)}))
    response.headers["x-request-id"] = request_id
    if settings.security_headers_enabled:
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["permissions-policy"] = "camera=(), microphone=(), geolocation=()"
        if settings.app_env.strip().lower() == "production":
            response.headers["strict-transport-security"] = "max-age=31536000; includeSubDomains"
    if request.url.path.startswith("/api/v1/auth"):
        response.headers["cache-control"] = "no-store"
    return response

if FastAPIInstrumentor:
    if settings.otel_exporter_otlp_endpoint:
        provider = TracerProvider(resource=Resource.create({"service.name": settings.otel_service_name}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otel_exporter_otlp_endpoint)))
        trace.set_tracer_provider(provider)
    FastAPIInstrumentor.instrument_app(app)

ROLE_PERMISSIONS = {
    Role.ADMIN: {"project:create", "project:view", "member:manage", "telemetry:ingest", "incident:update", "audit:view"},
    Role.DEVELOPER: {"project:view", "telemetry:ingest", "incident:update"},
    Role.REVIEWER: {"project:view", "incident:update", "audit:view"},
    Role.VIEWER: {"project:view"},
}

def _secure_cookies() -> bool:
    return settings.app_env.strip().lower() == "production"

class Credentials(BaseModel):
    email: str = Field(min_length=3)
    password: str = Field(min_length=12)

class AccountEmailRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)

class AccountTokenConfirm(BaseModel):
    token: str = Field(min_length=20, max_length=200)

class PasswordResetConfirm(AccountTokenConfirm):
    new_password: str = Field(min_length=12, max_length=256)

class MfaChallengeVerify(BaseModel):
    mfa_token: str = Field(min_length=20, max_length=1000)
    code: str | None = Field(default=None, min_length=6, max_length=6)
    recovery_code: str | None = Field(default=None, min_length=10, max_length=64)

class MfaCodeRequest(BaseModel):
    code: str | None = Field(default=None, min_length=6, max_length=6)
    recovery_code: str | None = Field(default=None, min_length=10, max_length=64)

class Registration(Credentials):
    organization_name: str = Field(min_length=2, max_length=120)

class ProjectCreate(BaseModel):
    name: str = Field(min_length=2, max_length=80)
    repository_url: str | None = None
    organization_id: str | None = None

class MemberAdd(BaseModel):
    email: str = Field(min_length=3)
    role: Role = Role.VIEWER

class OrganizationMemberChange(BaseModel):
    email: str = Field(min_length=3)
    role: Role = Role.VIEWER

class TelemetryIngest(BaseModel):
    service_id: str | None = None
    severity: str = Field(default="info", max_length=20)
    deduplication_key: str = Field(min_length=1, max_length=255)
    correlation_id: str | None = None
    payload: dict
    occurred_at: datetime | None = None

class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    service_id: str | None = None
    expires_at: datetime | None = None

class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    severity: str = Field(default="medium", max_length=20)
    fingerprint: str = Field(min_length=1, max_length=128)
    service_id: str | None = None

class IncidentStatusChange(BaseModel):
    status: str = Field(pattern="^(open|investigating|resolved|reopened)$")

class EvidenceCreate(BaseModel):
    source_type: str = Field(min_length=2, max_length=60)
    source_reference: str = Field(min_length=1, max_length=255)
    content: dict
    correlation_id: str | None = None
    occurred_at: datetime | None = None

class InvestigationNoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=10000)

class AssignmentChange(BaseModel):
    assignee_user_id: str
    status: str = Field(default="assigned", pattern="^(assigned|in_progress|complete)$")

class RepositoryCreate(BaseModel):
    url: str = Field(min_length=5, max_length=2048)
    provider: str = Field(default="git", max_length=40)
    default_branch: str = Field(default="main", max_length=255)
    credentials_secret_ref: str | None = Field(default=None, max_length=255)

class KnowledgeDocumentCreate(BaseModel):
    source_type: str = Field(min_length=2, max_length=60)
    source_reference: str = Field(min_length=1, max_length=512)
    title: str | None = Field(default=None, max_length=255)
    content: str = Field(min_length=1, max_length=500000)
    metadata: dict = Field(default_factory=dict)
    repository_snapshot_id: str | None = None

class KnowledgeSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=10000)
    top_k: int | None = Field(default=None, ge=1, le=50)

class RepositoryCodeSearchRequest(BaseModel):
    query: str = Field(min_length=2, max_length=500)
    limit: int = Field(default=20, ge=1, le=100)

class RemediationPlanCreate(BaseModel):
    title: str = Field(min_length=3, max_length=255)
    summary: str = Field(min_length=3, max_length=20000)
    repository_id: str | None = None
    risk: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    test_strategy: str = Field(min_length=3, max_length=10000)
    rollback_strategy: str = Field(min_length=3, max_length=10000)
    confidence: float = Field(ge=0, le=1)
    evidence_ids: list[str] = Field(default_factory=list, max_length=100)

class RemediationStatusChange(BaseModel):
    status: str = Field(pattern="^(draft|review|approved|rejected|superseded)$")

class ValidationExecutionRequest(BaseModel):
    test_profile: str = Field(default="python_compile", max_length=40)
    timeout_seconds: int = Field(default=300, ge=5, le=600)

class RecoveryVerificationRequest(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=120)
    execution_id: str

class ReplayRequest(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=120)

class RecoveryEvaluationRequest(BaseModel):
    replay_run_id: str
    status: str = Field(pattern="^(accepted|rejected)$")
    summary: str = Field(min_length=3, max_length=20000)
    scores: dict = Field(default_factory=dict)

class RecoveryFinalizeRequest(BaseModel):
    recovery_run_id: str

class AnalysisRunResponse(BaseModel):
    id: str
    incident_id: str
    status: str
    provider: str
    model: str
    input_hash: str
    result: dict | None = None
    error: str | None = None

def _audit(db: Session, user_id, organization_id, action: str, outcome: str, request_id: str | None = None, details: dict | None = None, project_id=None, target_type: str | None = None, target_id: str | None = None):
    if organization_id:
        db.add(AuditEvent(actor_user_id=user_id, organization_id=organization_id, project_id=project_id, action=action, outcome=outcome, request_id=request_id or str(uuid4()), target_type=target_type or action.split(".")[0], target_id=target_id or (str(project_id) if project_id else (str(user_id) if user_id else None)), details=details))

def _redact_evidence(value):
    secret_key = re.compile(r"(password|passwd|secret|token|api[_-]?key|authorization|private[_-]?key)", re.I)
    if isinstance(value, dict):
        return {key: "[REDACTED]" if secret_key.search(str(key)) else _redact_evidence(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_evidence(item) for item in value]
    if isinstance(value, str):
        return re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~-]+", r"\1[REDACTED]", value)
    return value


def _auto_ingest_knowledge(
    db: Session,
    *,
    project: Project,
    user: User,
    source_type: str,
    source_reference: str,
    content: str,
    title: str,
    metadata: dict | None = None,
    request_id: str | None = None,
    repository_snapshot_id=None,
) -> KnowledgeDocument | None:
    """Best-effort ingestion for operational records already being committed.

    Automatic indexing is feature-gated and isolated by the RAG service's nested
    transaction. A provider failure is audited but never makes the source API
    fail or rolls back the source record itself.
    """
    if not settings.rag_enabled:
        return None
    if settings.rag_async_ingestion:
        job = KnowledgeIngestionJob(
            project_id=project.id,
            repository_snapshot_id=repository_snapshot_id,
            created_by_user_id=user.id,
            source_type=source_type,
            source_reference=source_reference,
            title=title,
            content=redact(content).strip(),
            document_metadata=_redact_evidence(metadata or {}),
            status="queued",
            attempts=0,
            next_attempt_at=datetime.now(timezone.utc),
        )
        db.add(job)
        db.flush()
        _audit(
            db,
            user.id,
            project.organization_id,
            "knowledge.ingestion.queued",
            "success",
            request_id=request_id,
            details={"job_id": str(job.id), "source_type": source_type, "source_reference": source_reference[:512]},
            project_id=project.id,
            target_type="knowledge_ingestion_job",
            target_id=str(job.id),
        )
        return None
    try:
        document, chunk_count, deduplicated = ingest_knowledge_source(
            db,
            project_id=project.id,
            source_type=source_type,
            source_reference=source_reference,
            content=content,
            title=title,
            metadata=metadata,
            created_by_user_id=user.id,
            repository_snapshot_id=repository_snapshot_id,
            settings=settings,
        )
    except (EmbeddingProviderError, ValueError, IntegrityError) as error:
        _audit(
            db,
            user.id,
            project.organization_id,
            "knowledge.auto_ingestion_failed",
            "failure",
            request_id=request_id,
            details={"source_type": source_type, "source_reference": source_reference[:512], "reason": type(error).__name__},
            project_id=project.id,
            target_type="knowledge_source",
        )
        return None
    _audit(
        db,
        user.id,
        project.organization_id,
        "knowledge.auto_ingested",
        "success",
        request_id=request_id,
        details={"document_id": str(document.id), "source_type": source_type, "chunk_count": chunk_count, "deduplicated": deduplicated, "embedding_model": settings.ollama_embedding_model},
        project_id=project.id,
        target_type="knowledge_document",
        target_id=str(document.id),
    )
    return document

def _incident_for_access(db: Session, incident_id: str, user: User, roles: set[Role]):
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    project, role = _project_access(db, user, str(incident.project_id), roles)
    return incident, project, role

def _organization_id(db: Session, user_id):
    return db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user_id))

def _access_token(user: User, session_id) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user.id), "sid": str(session_id), "ver": user.token_version, "jti": secrets.token_hex(16), "iat": now, "exp": now + timedelta(minutes=settings.access_token_minutes)}, settings.jwt_secret, algorithm="HS256")

def _new_refresh_token(db: Session, user: User, family=None, parent=None, request: Request | None = None):
    raw = secrets.token_urlsafe(48)
    record = RefreshToken(user_id=user.id, token_hash=hashlib.sha256(raw.encode()).hexdigest(), token_family=family or uuid4(), parent_token_id=parent.id if parent else None, expires_at=datetime.now(timezone.utc) + timedelta(days=settings.refresh_token_days), user_agent=request.headers.get("user-agent") if request else None, ip_address=request.client.host if request and request.client else None)
    db.add(record)
    db.flush()
    return raw, record

def _new_account_token(db: Session, user: User, purpose: str, minutes: int, request: Request | None = None) -> tuple[str, AccountToken]:
    raw = secrets.token_urlsafe(48)
    record = AccountToken(user_id=user.id, purpose=purpose, token_hash=hashlib.sha256(raw.encode()).hexdigest(), expires_at=datetime.now(timezone.utc) + timedelta(minutes=minutes), requested_ip=request.client.host if request and request.client else None, user_agent=request.headers.get("user-agent") if request else None)
    db.add(record)
    db.flush()
    return raw, record

def _account_token_for_use(db: Session, raw_token: str, purpose: str) -> AccountToken:
    record = db.scalar(select(AccountToken).where(AccountToken.token_hash == hashlib.sha256(raw_token.encode()).hexdigest(), AccountToken.purpose == purpose, AccountToken.consumed_at.is_(None)))
    if not record or record.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="Invalid or expired account token")
    return record

def _development_token(raw_token: str) -> str | None:
    return raw_token if settings.app_env.strip().lower() in {"development", "test"} else None

def _mfa_cipher() -> Fernet:
    key = base64.urlsafe_b64encode(hashlib.sha256(settings.jwt_secret.encode()).digest())
    return Fernet(key)

def _encrypt_mfa_secret(secret: str) -> str:
    return _mfa_cipher().encrypt(secret.encode()).decode()

def _decrypt_mfa_secret(user: User) -> str | None:
    if not user.mfa_secret_encrypted:
        return None
    try:
        return _mfa_cipher().decrypt(user.mfa_secret_encrypted.encode()).decode()
    except (InvalidToken, ValueError):
        return None

def _totp_code(secret: str, timestamp: float | None = None) -> str:
    timestamp = time.time() if timestamp is None else timestamp
    counter = int(timestamp // 30)
    padded = secret + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{value:06d}"

def _verify_totp(secret: str, code: str | None) -> bool:
    if not code or not code.isdigit() or len(code) != 6:
        return False
    now = time.time()
    return any(hmac.compare_digest(_totp_code(secret, now + offset * 30), code) for offset in (-1, 0, 1))

def _new_mfa_recovery_codes() -> tuple[list[str], list[str]]:
    raw_codes = [secrets.token_hex(10) for _ in range(10)]
    return raw_codes, [hashlib.sha256(code.encode()).hexdigest() for code in raw_codes]

def _consume_recovery_code(user: User, recovery_code: str | None) -> bool:
    if not recovery_code or not user.mfa_recovery_codes:
        return False
    digest = hashlib.sha256(recovery_code.strip().lower().encode()).hexdigest()
    remaining = list(user.mfa_recovery_codes)
    for index, stored in enumerate(remaining):
        if hmac.compare_digest(stored, digest):
            remaining.pop(index)
            user.mfa_recovery_codes = remaining
            return True
    return False

def _mfa_challenge(user: User) -> str:
    now = datetime.now(timezone.utc)
    return jwt.encode({"sub": str(user.id), "typ": "mfa_challenge", "ver": user.token_version, "iat": now, "exp": now + timedelta(minutes=5), "jti": secrets.token_hex(16)}, settings.jwt_secret, algorithm="HS256")

def _user_from_mfa_challenge(db: Session, raw_token: str) -> User:
    try:
        payload = jwt.decode(raw_token, settings.jwt_secret, algorithms=["HS256"])
        if payload.get("typ") != "mfa_challenge" or not payload.get("sub"):
            raise ValueError("wrong token type")
        user = db.get(User, payload["sub"])
        if not user or not user.is_active or not user.mfa_enabled or payload.get("ver") != user.token_version:
            raise ValueError("invalid challenge")
        return user
    except (jwt.InvalidTokenError, KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired MFA challenge")

def _oidc_discovery() -> dict:
    if not settings.oidc_enabled or not settings.oidc_issuer_url or not settings.oidc_client_id:
        raise HTTPException(status_code=404, detail="OIDC is not configured")
    try:
        response = httpx.get(f"{settings.oidc_issuer_url.rstrip('/')}/.well-known/openid-configuration", timeout=10)
        response.raise_for_status()
        document = response.json()
    except (httpx.HTTPError, ValueError) as error:
        raise HTTPException(status_code=503, detail=f"OIDC provider unavailable: {type(error).__name__}")
    required = ("authorization_endpoint", "token_endpoint", "jwks_uri")
    if any(not document.get(key) for key in required):
        raise HTTPException(status_code=503, detail="OIDC discovery document is incomplete")
    return document

def _oidc_claims(discovery: dict, id_token: str) -> dict:
    try:
        header = jwt.get_unverified_header(id_token)
        algorithm = header.get("alg")
        if algorithm not in {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}:
            raise ValueError("unsupported OIDC signing algorithm")
        signing_key = jwt.PyJWKClient(discovery["jwks_uri"], cache_jwk_set=True, lifespan=300).get_signing_key_from_jwt(id_token).key
        return jwt.decode(id_token, signing_key, algorithms=[algorithm], audience=settings.oidc_client_id, issuer=settings.oidc_issuer_url)
    except (jwt.InvalidTokenError, KeyError, ValueError, httpx.HTTPError) as error:
        raise HTTPException(status_code=401, detail=f"Invalid OIDC identity token: {type(error).__name__}")

def _oidc_email(claims: dict) -> str:
    email = claims.get("email")
    verified = claims.get("email_verified") is True or str(claims.get("email_verified", "")).lower() == "true"
    if not isinstance(email, str) or not email.strip() or not verified:
        raise HTTPException(status_code=403, detail="OIDC provider did not return a verified email")
    return email.strip().lower()

def _mfa_factor_valid(user: User, code: str | None, recovery_code: str | None) -> bool:
    secret = _decrypt_mfa_secret(user)
    if code and secret and _verify_totp(secret, code):
        return True
    return _consume_recovery_code(user, recovery_code)

def _api_key_hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

def _resolve_repository_secret(secret_ref: str | None) -> str | None:
    if not secret_ref:
        return None

    def extract_token(secret_value: str | None) -> str | None:
        if not secret_value:
            return None
        try:
            decoded = json.loads(secret_value)
        except json.JSONDecodeError:
            return secret_value
        if isinstance(decoded, dict):
            for key in ("token", "access_token", "password", "secret"):
                candidate = decoded.get(key)
                if isinstance(candidate, str) and candidate:
                    return candidate
        return None

    if settings.repository_secret_provider == "aws_secrets_manager":
        try:
            import boto3
            client = boto3.client("secretsmanager", region_name=settings.aws_secrets_manager_region)
            value = client.get_secret_value(SecretId=secret_ref, VersionStage="AWSCURRENT").get("SecretString")
            return extract_token(value)
        except Exception as error:
            raise HTTPException(status_code=503, detail=f"Repository secret provider unavailable: {type(error).__name__}")
    if settings.repository_secret_provider == "environment" and secret_ref.startswith("env://"):
        return extract_token(os.environ.get(secret_ref.removeprefix("env://")))
    raise HTTPException(status_code=503, detail="Repository credentials require a configured external secret provider")

def _telemetry_principal(project_id: str, authorization: str | None, x_api_key: str | None, db: Session):
    if x_api_key:
        project = db.get(Project, project_id)
        digest = _api_key_hash(x_api_key)
        key = db.scalar(select(ApiKey).where(ApiKey.key_hash == digest))
        now = datetime.now(timezone.utc)
        if not project or not key or key.project_id != project.id or key.revoked_at is not None or (key.expires_at and key.expires_at <= now):
            if project:
                _audit(db, None, project.organization_id, "telemetry.api_key.rejected", "rejected", details={"key_prefix": x_api_key[:12]}, project_id=project.id)
                db.commit()
            raise HTTPException(status_code=401, detail="Invalid or revoked telemetry API key")
        return None, key
    return current_user(authorization, db), None

def _rate_limit(key: str, limit: int, window_seconds: int) -> bool:
    try:
        client = redis.Redis.from_url(settings.rate_limit_redis_url, decode_responses=True, socket_connect_timeout=0.2, socket_timeout=0.2)
        bucket = f"sentinelforge:ratelimit:{key}"
        count = client.incr(bucket)
        if count == 1:
            client.expire(bucket, window_seconds)
        return count <= limit
    except redis.RedisError:
        now = datetime.now(timezone.utc)
        count, expires = _local_rate_limits.get(key, (0, now))
        if now >= expires:
            count, expires = 0, now + timedelta(seconds=window_seconds)
        count += 1
        _local_rate_limits[key] = (count, expires)
        return count <= limit

def _revoke_family(db: Session, family, reason: str) -> None:
    for token in db.scalars(select(RefreshToken).where(RefreshToken.token_family == family, RefreshToken.revoked_at.is_(None))):
        token.revoked_at = datetime.now(timezone.utc)
        token.revocation_reason = reason

def current_user(authorization: str | None = Header(default=None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Bearer token required")
    try:
        payload = jwt.decode(authorization.removeprefix("Bearer ").strip(), settings.jwt_secret, algorithms=["HS256"])
        user = db.get(User, payload["sub"])
        session = db.get(RefreshToken, payload["sid"])
        if not user or not session or session.user_id != user.id or session.revoked_at is not None or session.expires_at <= datetime.now(timezone.utc) or payload.get("ver") != user.token_version:
            user = None
    except (jwt.InvalidTokenError, KeyError, ValueError):
        user = None
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    return user

def _project_access(db: Session, user: User, project_id: str, allowed_roles: set[Role]) -> tuple[Project, str]:
    project = db.get(Project, project_id)
    if not project:
        raise HTTPException(status_code=404, detail="Project not found")
    org_role = db.scalar(select(OrganizationMember.role).where(OrganizationMember.organization_id == project.organization_id, OrganizationMember.user_id == user.id))
    if org_role == Role.ADMIN.value:
        return project, Role.ADMIN
    project_role = db.scalar(select(ProjectMember.role).where(ProjectMember.project_id == project.id, ProjectMember.user_id == user.id))
    if project_role not in {role.value for role in allowed_roles}:
        _audit(db, user.id, project.organization_id, "authorization.denied", "rejected", details={"project_id": str(project.id)}, project_id=project.id)
        db.commit()
        raise HTTPException(status_code=403, detail="Insufficient project permissions")
    return project, project_role

def _role_set(*roles: Role) -> set[Role]:
    return set(roles)

def _slug(value: str) -> str:
    return "-".join(value.lower().strip().split())

def _require_org_admin(db: Session, user: User, organization_id: str) -> Organization:
    organization = db.get(Organization, organization_id)
    if not organization:
        raise HTTPException(status_code=404, detail="Organization not found")
    role = db.scalar(select(OrganizationMember.role).where(OrganizationMember.organization_id == organization.id, OrganizationMember.user_id == user.id))
    if role != Role.ADMIN.value:
        _audit(db, user.id, organization.id, "authorization.denied", "rejected", details={"organization_id": str(organization.id)})
        db.commit()
        raise HTTPException(status_code=403, detail="Organization admin permission required")
    return organization

@app.get("/health", tags=["system"])
def health() -> dict:
    return {"status": "ok", "service": "sentinelforge-api", "timestamp": datetime.now(timezone.utc)}

@app.get("/health/live", tags=["system"])
def liveness() -> dict:
    return {"status": "alive", "service": "sentinelforge-api", "timestamp": datetime.now(timezone.utc)}

@app.get("/health/ready", tags=["system"])
def readiness() -> dict:
    from .db import engine
    dependency_status = {}
    try:
        with engine.connect() as connection:
            connection.exec_driver_sql("SELECT 1")
        dependency_status["database"] = {"status": "ok"}
    except Exception as error:
        dependency_status["database"] = {"status": "unavailable", "error": type(error).__name__}
    try:
        client = redis.Redis.from_url(settings.valkey_url, socket_connect_timeout=0.2, socket_timeout=0.2)
        client.ping()
        dependency_status["valkey"] = {"status": "ok"}
    except redis.RedisError as error:
        dependency_status["valkey"] = {"status": "unavailable", "error": type(error).__name__}
    if settings.rag_enabled:
        try:
            response = httpx.get(f"{settings.ollama_base_url.rstrip('/')}/api/tags", timeout=0.5)
            response.raise_for_status()
            dependency_status["ollama"] = {"status": "ok"}
        except (httpx.HTTPError, OSError) as error:
            dependency_status["ollama"] = {"status": "unavailable", "error": type(error).__name__}
    else:
        dependency_status["ollama"] = {"status": "optional"}
    production = settings.app_env.strip().lower() == "production"
    ready = dependency_status["database"]["status"] == "ok" and (not production or dependency_status["valkey"]["status"] == "ok") and (not settings.rag_enabled or dependency_status["ollama"]["status"] == "ok")
    return {"status": "ok" if ready else "degraded", "service": "sentinelforge-api", "ready": ready, "dependencies": dependency_status, "timestamp": datetime.now(timezone.utc)}

@app.get("/metrics", tags=["system"])
def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

@app.post("/api/v1/auth/register", status_code=201, tags=["auth"])
def register(payload: Registration, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    normalized = payload.email.strip().lower()
    if db.scalar(select(User).where(User.email_normalized == normalized)):
        raise HTTPException(status_code=409, detail="An account with these details already exists")
    organization = Organization(name=payload.organization_name.strip(), slug=f"{secrets.token_hex(8)}")
    user = User(email=payload.email.strip(), email_normalized=normalized, password_hash=password_hash.hash(payload.password), is_verified=False)
    db.add_all([organization, user]); db.flush()
    db.add(OrganizationMember(organization_id=organization.id, user_id=user.id, role=Role.ADMIN))
    refresh, refresh_record = _new_refresh_token(db, user, request=request)
    _audit(db, user.id, organization.id, "auth.register", "success", request.headers.get("x-request-id"))
    db.commit()
    response.set_cookie("sentinelforge_refresh", refresh, httponly=True, secure=_secure_cookies(), samesite="lax", max_age=settings.refresh_token_days * 86400)
    return {"access_token": _access_token(user, refresh_record.id), "token_type": "bearer", "user": {"id": str(user.id), "email": user.email}}

def _finish_login(user: User, request: Request, response: Response, db: Session, audit_action: str = "auth.login.success") -> dict:
    refresh, refresh_record = _new_refresh_token(db, user, request=request)
    user.last_login_at = datetime.now(timezone.utc)
    user.failed_login_attempts = 0
    user.locked_until = None
    _audit(db, user.id, _organization_id(db, user.id), audit_action, "success", request.headers.get("x-request-id"))
    _metric(AUTH_EVENTS, audit_action, "success")
    db.commit()
    response.set_cookie("sentinelforge_refresh", refresh, httponly=True, secure=_secure_cookies(), samesite="lax", max_age=settings.refresh_token_days * 86400)
    return {"access_token": _access_token(user, refresh_record.id), "token_type": "bearer", "user": {"id": str(user.id), "email": user.email}}

@app.post("/api/v1/auth/login", tags=["auth"])
def login(credentials: Credentials, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    normalized = credentials.email.strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    if not _rate_limit(f"login:{client_ip}:{normalized}", settings.login_rate_limit, settings.login_rate_window_seconds):
        user = db.scalar(select(User).where(User.email_normalized == normalized))
        if user:
            _audit(db, user.id, _organization_id(db, user.id), "auth.login.rate_limited", "rejected", request.headers.get("x-request-id"))
            db.commit()
        _metric(AUTH_EVENTS, "auth.login.rate_limited", "rejected")
        raise HTTPException(status_code=429, detail="Too many login attempts; try again later")
    user = db.scalar(select(User).where(User.email_normalized == normalized).with_for_update())
    now = datetime.now(timezone.utc)
    if user and user.locked_until and user.locked_until > now:
        _audit(db, user.id, _organization_id(db, user.id), "auth.login.locked", "rejected", request.headers.get("x-request-id"))
        db.commit()
        _metric(AUTH_EVENTS, "auth.login.locked", "rejected")
        raise HTTPException(status_code=429, detail="Account temporarily locked; try again later")
    if user and not user.is_active:
        _audit(db, user.id, _organization_id(db, user.id), "auth.login.inactive", "rejected", request.headers.get("x-request-id"))
        db.commit()
        _metric(AUTH_EVENTS, "auth.login.inactive", "rejected")
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user and settings.require_email_verification and not user.is_verified:
        _audit(db, user.id, _organization_id(db, user.id), "auth.login.unverified", "rejected", request.headers.get("x-request-id"))
        db.commit()
        _metric(AUTH_EVENTS, "auth.login.unverified", "rejected")
        raise HTTPException(status_code=403, detail="Email verification required")
    action = "auth.login.failure"
    if not user or not password_hash.verify(credentials.password, user.password_hash):
        if user:
            user.failed_login_attempts += 1
            if user.failed_login_attempts >= settings.failed_password_threshold:
                user.locked_until = now + timedelta(minutes=settings.login_lockout_minutes)
                action = "auth.login.locked"
            org_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id))
            if org_id:
                _audit(db, user.id, org_id, action, "failure", request.headers.get("x-request-id"))
                db.commit()
        _metric(AUTH_EVENTS, action, "rejected")
        raise HTTPException(status_code=401, detail="Invalid email or password")
    if user.mfa_enabled:
        user.failed_login_attempts = 0
        user.locked_until = None
        _audit(db, user.id, _organization_id(db, user.id), "auth.login.mfa_required", "success", request.headers.get("x-request-id"))
        _metric(AUTH_EVENTS, "auth.login.mfa_required", "success")
        db.commit()
        return {"mfa_required": True, "mfa_token": _mfa_challenge(user), "token_type": "bearer", "user": {"id": str(user.id), "email": user.email}}
    return _finish_login(user, request, response, db)

@app.post("/api/v1/auth/mfa/verify", tags=["auth"])
def verify_mfa_challenge(payload: MfaChallengeVerify, request: Request, response: Response, db: Session = Depends(get_db)) -> dict:
    user = _user_from_mfa_challenge(db, payload.mfa_token)
    client_ip = request.client.host if request.client else "unknown"
    if not _rate_limit(f"mfa:{client_ip}:{user.id}", 10, 300):
        _audit(db, user.id, _organization_id(db, user.id), "auth.mfa.rate_limited", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=429, detail="Too many MFA attempts; try again later")
    if not _mfa_factor_valid(user, payload.code, payload.recovery_code):
        _audit(db, user.id, _organization_id(db, user.id), "auth.mfa.failure", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid MFA code")
    result = _finish_login(user, request, response, db)
    result["mfa_verified"] = True
    return result

@app.post("/api/v1/auth/mfa/setup", tags=["auth"])
def setup_mfa(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    if user.mfa_enabled:
        raise HTTPException(status_code=409, detail="MFA is already enabled")
    secret = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
    user.mfa_secret_encrypted = _encrypt_mfa_secret(secret)
    db.commit()
    issuer = quote("SentinelForge AI", safe="")
    account = quote(user.email, safe="")
    return {"secret": secret, "otpauth_uri": f"otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm=SHA1&digits=6&period=30"}

@app.post("/api/v1/auth/mfa/enable", tags=["auth"])
def enable_mfa(payload: MfaCodeRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    secret = _decrypt_mfa_secret(user)
    if user.mfa_enabled or not secret:
        raise HTTPException(status_code=400, detail="MFA setup is not pending")
    if not _verify_totp(secret, payload.code):
        _audit(db, user.id, _organization_id(db, user.id), "auth.mfa.enable_failed", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=400, detail="Invalid MFA code")
    recovery_codes, recovery_hashes = _new_mfa_recovery_codes()
    user.mfa_enabled = True
    user.mfa_recovery_codes = recovery_hashes
    user.mfa_enabled_at = datetime.now(timezone.utc)
    _audit(db, user.id, _organization_id(db, user.id), "auth.mfa.enabled", "success", request.headers.get("x-request-id"))
    db.commit()
    return {"status": "enabled", "recovery_codes": recovery_codes}

@app.post("/api/v1/auth/mfa/disable", tags=["auth"])
def disable_mfa(payload: MfaCodeRequest, request: Request, response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    if not user.mfa_enabled or not _mfa_factor_valid(user, payload.code, payload.recovery_code):
        _audit(db, user.id, _organization_id(db, user.id), "auth.mfa.disable_failed", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=401, detail="Valid MFA code required")
    now = datetime.now(timezone.utc)
    user.mfa_enabled = False
    user.mfa_secret_encrypted = None
    user.mfa_recovery_codes = None
    user.mfa_enabled_at = None
    user.token_version += 1
    for session in db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))):
        session.revoked_at = now
        session.revocation_reason = "mfa-disabled"
    _audit(db, user.id, _organization_id(db, user.id), "auth.mfa.disabled", "success", request.headers.get("x-request-id"))
    db.commit()
    response.delete_cookie("sentinelforge_refresh")
    return {"status": "disabled", "sessions_revoked": True}

@app.get("/api/v1/auth/oidc/{provider}/authorize", tags=["auth"])
def oidc_authorize(provider: str, request: Request, db: Session = Depends(get_db)) -> RedirectResponse:
    if provider != "oidc":
        raise HTTPException(status_code=404, detail="OIDC provider not found")
    discovery = _oidc_discovery()
    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    redirect_uri = settings.oidc_redirect_uri or str(request.url_for("oidc_callback", provider=provider))
    db.add(OidcLoginState(provider=provider, state_hash=hashlib.sha256(state.encode()).hexdigest(), nonce_hash=hashlib.sha256(nonce.encode()).hexdigest(), redirect_uri=redirect_uri, expires_at=datetime.now(timezone.utc) + timedelta(minutes=10), requested_ip=request.client.host if request.client else None, user_agent=request.headers.get("user-agent")))
    db.commit()
    params = {"client_id": settings.oidc_client_id, "response_type": "code", "redirect_uri": redirect_uri, "scope": settings.oidc_scopes, "state": state, "nonce": nonce}
    return RedirectResponse(f"{discovery['authorization_endpoint']}?{urlencode(params)}", status_code=307)

@app.get("/api/v1/auth/oidc/{provider}/callback", tags=["auth"])
def oidc_callback(provider: str, request: Request, response: Response, code: str | None = Query(default=None), state: str | None = Query(default=None), error: str | None = Query(default=None), db: Session = Depends(get_db)) -> dict:
    if provider != "oidc" or not state:
        raise HTTPException(status_code=400, detail="Invalid OIDC callback")
    state_record = db.scalar(select(OidcLoginState).where(OidcLoginState.provider == provider, OidcLoginState.state_hash == hashlib.sha256(state.encode()).hexdigest()).with_for_update())
    now = datetime.now(timezone.utc)
    if not state_record or state_record.consumed_at is not None or state_record.expires_at <= now:
        raise HTTPException(status_code=400, detail="Invalid or expired OIDC state")
    state_record.consumed_at = now
    db.commit()
    if error or not code:
        raise HTTPException(status_code=401, detail="OIDC authorization was not completed")
    discovery = _oidc_discovery()
    try:
        token_response = httpx.post(discovery["token_endpoint"], data={"grant_type": "authorization_code", "code": code, "redirect_uri": state_record.redirect_uri, "client_id": settings.oidc_client_id, "client_secret": settings.oidc_client_secret}, timeout=10)
        token_response.raise_for_status()
        token_document = token_response.json()
        id_token = token_document.get("id_token")
        if not isinstance(id_token, str):
            raise ValueError("missing id_token")
        claims = _oidc_claims(discovery, id_token)
        if not hmac.compare_digest(hashlib.sha256(str(claims.get("nonce", "")).encode()).hexdigest(), state_record.nonce_hash):
            raise ValueError("OIDC nonce mismatch")
        email = _oidc_email(claims)
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise ValueError("missing OIDC subject")
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError, KeyError) as error:
        raise HTTPException(status_code=401, detail=f"OIDC authentication failed: {type(error).__name__}")

    identity = db.scalar(select(ExternalIdentity).where(ExternalIdentity.provider == provider, ExternalIdentity.subject == subject))
    user = db.get(User, identity.user_id) if identity else db.scalar(select(User).where(User.email_normalized == email))
    if user and not user.is_active:
        _audit(db, user.id, _organization_id(db, user.id), "auth.oidc.login.inactive", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=401, detail="User is inactive")
    if not identity and user and not user.is_verified:
        _audit(db, user.id, _organization_id(db, user.id), "auth.oidc.login.unverified", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=403, detail="Existing account must be verified before OIDC linking")
    if not user:
        if not settings.oidc_auto_provision:
            raise HTTPException(status_code=403, detail="OIDC account is not provisioned")
        organization = Organization(name=f"{email} Organization", slug=f"sso-{secrets.token_hex(8)}")
        user = User(email=email, email_normalized=email, password_hash=password_hash.hash(secrets.token_urlsafe(48)), is_verified=True)
        db.add_all([organization, user])
        db.flush()
        db.add(OrganizationMember(organization_id=organization.id, user_id=user.id, role=Role.ADMIN))
        _audit(db, user.id, organization.id, "auth.oidc.provisioned", "success", request.headers.get("x-request-id"), details={"provider": provider})
    elif not identity:
        user.is_verified = True
    if not identity:
        db.add(ExternalIdentity(user_id=user.id, provider=provider, subject=subject, email_at_link=email, last_login_at=now))
    else:
        identity.last_login_at = now
    return _finish_login(user, request, response, db, audit_action="auth.oidc.login.success")

@app.post("/api/v1/auth/refresh", tags=["auth"])
def refresh_access_token(request: Request, response: Response, refresh: str | None = Cookie(default=None, alias="sentinelforge_refresh"), db: Session = Depends(get_db)) -> dict:
    if not refresh or not _rate_limit(f"refresh:{request.client.host if request.client else 'unknown'}", 30, 3600):
        raise HTTPException(status_code=401, detail="Valid refresh token required")
    digest = hashlib.sha256(refresh.encode()).hexdigest()
    record = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == digest))
    now = datetime.now(timezone.utc)
    if not record:
        raise HTTPException(status_code=401, detail="Valid refresh token required")
    if record.revoked_at:
        _revoke_family(db, record.token_family, "refresh-reuse-detected")
        user = db.get(User, record.user_id)
        _audit(db, user.id if user else None, _organization_id(db, user.id) if user else None, "auth.refresh.reuse_detected", "rejected", request.headers.get("x-request-id"))
        db.commit()
        raise HTTPException(status_code=401, detail="Refresh token reuse detected")
    if record.expires_at <= now:
        raise HTTPException(status_code=401, detail="Refresh token expired")
    user = db.get(User, record.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=401, detail="User is inactive")
    record.revoked_at = now
    record.revocation_reason = "rotated"
    record.last_used_at = now
    new_raw, new_record = _new_refresh_token(db, user, family=record.token_family, parent=record, request=request)
    record.replaced_by_token_id = new_record.id
    _audit(db, user.id, _organization_id(db, user.id), "auth.refresh.rotated", "success", request.headers.get("x-request-id"))
    db.commit()
    response.set_cookie("sentinelforge_refresh", new_raw, httponly=True, secure=_secure_cookies(), samesite="lax", max_age=settings.refresh_token_days * 86400)
    return {"access_token": _access_token(user, new_record.id), "token_type": "bearer"}

@app.get("/api/v1/auth/me", tags=["auth"])
def me(user: User = Depends(current_user)) -> dict:
    return {"id": str(user.id), "email": user.email, "is_active": user.is_active}

@app.post("/api/v1/auth/logout", tags=["auth"])
def logout(response: Response, refresh: str | None = Cookie(default=None, alias="sentinelforge_refresh"), db: Session = Depends(get_db)) -> dict:
    if refresh:
        record = db.scalar(select(RefreshToken).where(RefreshToken.token_hash == hashlib.sha256(refresh.encode()).hexdigest()))
        if record:
            if record.revoked_at is None:
                record.revoked_at = datetime.now(timezone.utc)
                record.revocation_reason = "logout"
            _audit(db, record.user_id, _organization_id(db, record.user_id), "auth.logout", "success")
            db.commit()
    response.delete_cookie("sentinelforge_refresh")
    return {"status": "logged_out"}

@app.post("/api/v1/auth/logout-all", tags=["auth"])
def logout_all(response: Response, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    for token in db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))):
        token.revoked_at = datetime.now(timezone.utc)
        token.revocation_reason = "logout-all"
    user.token_version += 1
    _audit(db, user.id, _organization_id(db, user.id), "auth.logout_all", "success")
    db.commit()
    response.delete_cookie("sentinelforge_refresh")
    return {"status": "logged_out_all_sessions"}

@app.post("/api/v1/auth/email-verification/request", tags=["auth"])
def request_email_verification(payload: AccountEmailRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    normalized = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email_normalized == normalized))
    response = {"status": "accepted", "verification_token": None}
    if user and not user.is_verified:
        now = datetime.now(timezone.utc)
        for pending in db.scalars(select(AccountToken).where(AccountToken.user_id == user.id, AccountToken.purpose == "email_verification", AccountToken.consumed_at.is_(None))):
            pending.consumed_at = now
        raw, _ = _new_account_token(db, user, "email_verification", settings.email_verification_minutes, request)
        _audit(db, user.id, _organization_id(db, user.id), "auth.email_verification.requested", "success", request.headers.get("x-request-id"))
        db.commit()
        try:
            send_verification_email(user.email, raw, settings)
        except EmailDeliveryError:
            _audit(db, user.id, _organization_id(db, user.id), "auth.email_verification.delivery_failed", "failure", request.headers.get("x-request-id"))
            db.commit()
        response["verification_token"] = _development_token(raw)
    return response

@app.post("/api/v1/auth/email-verification/confirm", tags=["auth"])
def confirm_email_verification(payload: AccountTokenConfirm, request: Request, db: Session = Depends(get_db)) -> dict:
    token = _account_token_for_use(db, payload.token, "email_verification")
    user = db.get(User, token.user_id)
    if not user:
        raise HTTPException(status_code=400, detail="Invalid account token")
    token.consumed_at = datetime.now(timezone.utc)
    user.is_verified = True
    _audit(db, user.id, _organization_id(db, user.id), "auth.email_verification.completed", "success", request.headers.get("x-request-id"))
    db.commit()
    return {"status": "verified", "user_id": str(user.id)}

@app.post("/api/v1/auth/password-reset/request", tags=["auth"])
def request_password_reset(payload: AccountEmailRequest, request: Request, db: Session = Depends(get_db)) -> dict:
    normalized = payload.email.strip().lower()
    user = db.scalar(select(User).where(User.email_normalized == normalized))
    response = {"status": "accepted", "reset_token": None}
    if user:
        now = datetime.now(timezone.utc)
        for pending in db.scalars(select(AccountToken).where(AccountToken.user_id == user.id, AccountToken.purpose == "password_reset", AccountToken.consumed_at.is_(None))):
            pending.consumed_at = now
        raw, _ = _new_account_token(db, user, "password_reset", settings.password_reset_minutes, request)
        _audit(db, user.id, _organization_id(db, user.id), "auth.password_reset.requested", "success", request.headers.get("x-request-id"))
        db.commit()
        try:
            send_password_reset_email(user.email, raw, settings)
        except EmailDeliveryError:
            _audit(db, user.id, _organization_id(db, user.id), "auth.password_reset.delivery_failed", "failure", request.headers.get("x-request-id"))
            db.commit()
        response["reset_token"] = _development_token(raw)
    return response

@app.post("/api/v1/auth/password-reset/confirm", tags=["auth"])
def confirm_password_reset(payload: PasswordResetConfirm, request: Request, db: Session = Depends(get_db)) -> dict:
    token = _account_token_for_use(db, payload.token, "password_reset")
    user = db.get(User, token.user_id)
    if not user or not user.is_active:
        raise HTTPException(status_code=400, detail="Invalid account token")
    now = datetime.now(timezone.utc)
    token.consumed_at = now
    user.password_hash = password_hash.hash(payload.new_password)
    user.failed_login_attempts = 0
    user.locked_until = None
    user.token_version += 1
    for session in db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))):
        session.revoked_at = now
        session.revocation_reason = "password-reset"
    _audit(db, user.id, _organization_id(db, user.id), "auth.password_reset.completed", "success", request.headers.get("x-request-id"))
    db.commit()
    return {"status": "password_reset", "sessions_revoked": True}

@app.get("/api/v1/auth/sessions", tags=["auth"])
def list_auth_sessions(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    sessions = db.scalars(select(RefreshToken).where(RefreshToken.user_id == user.id).order_by(RefreshToken.issued_at.desc()).limit(50)).all()
    return {"sessions": [{"id": str(session.id), "user_agent": session.user_agent, "ip_address": session.ip_address, "issued_at": session.issued_at, "expires_at": session.expires_at, "revoked_at": session.revoked_at, "revocation_reason": session.revocation_reason, "active": session.revoked_at is None and session.expires_at > datetime.now(timezone.utc)} for session in sessions]}

@app.delete("/api/v1/auth/sessions/{session_id}", tags=["auth"])
def revoke_auth_session(session_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    session = db.get(RefreshToken, session_id)
    if not session or session.user_id != user.id:
        raise HTTPException(status_code=404, detail="Session not found")
    if session.revoked_at is None:
        session.revoked_at = datetime.now(timezone.utc)
        session.revocation_reason = "session-revoked"
        _audit(db, user.id, _organization_id(db, user.id), "auth.session.revoked", "success", request.headers.get("x-request-id"), details={"session_id": str(session.id)})
        db.commit()
    return {"status": "session_revoked", "session_id": str(session.id)}

@app.get("/api/v1/projects", tags=["projects"])
def list_projects(user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    organization_ids = db.scalars(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id)).all()
    admin_organization_ids = db.scalars(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id, OrganizationMember.role == Role.ADMIN.value)).all()
    records = db.scalars(
        select(Project)
        .outerjoin(ProjectMember, ProjectMember.project_id == Project.id)
        .where(
            Project.organization_id.in_(organization_ids),
            or_(
                Project.organization_id.in_(admin_organization_ids),
                ProjectMember.user_id == user.id,
            ),
        )
        .distinct()
        .order_by(Project.created_at.desc())
    ).all()
    return {"projects": [{"id": str(p.id), "name": p.name, "slug": p.slug, "repository_url": p.repository_url, "organization_id": str(p.organization_id)} for p in records]}

@app.post("/api/v1/projects/{project_id}/knowledge/documents", status_code=201, tags=["knowledge"])
def ingest_knowledge_document(project_id: str, payload: KnowledgeDocumentCreate, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    if not settings.rag_enabled:
        raise HTTPException(status_code=503, detail="RAG is not enabled")
    project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN, Role.DEVELOPER))
    snapshot = None
    if payload.repository_snapshot_id:
        snapshot = db.get(RepositorySnapshot, payload.repository_snapshot_id)
        if not snapshot or snapshot.project_id != project.id:
            raise HTTPException(status_code=400, detail="Repository snapshot does not belong to this project")
    cleaned_content = _redact_evidence(payload.content)
    chunks = split_document(cleaned_content)
    if not chunks:
        raise HTTPException(status_code=422, detail="Knowledge document has no usable content")
    digest = content_hash(cleaned_content)
    document = KnowledgeDocument(project_id=project.id, repository_snapshot_id=snapshot.id if snapshot else None, created_by_user_id=user.id, source_type=payload.source_type.strip(), source_reference=payload.source_reference.strip(), content_hash=digest, title=payload.title.strip() if payload.title else None, document_metadata=_redact_evidence(payload.metadata), status="pending")
    db.add(document)
    db.flush()
    chunk_records = []
    try:
        for ordinal, chunk_text in enumerate(chunks):
            record = KnowledgeChunk(document_id=document.id, project_id=project.id, ordinal=ordinal, content=chunk_text, content_hash=content_hash(chunk_text), embedding=embed_text(chunk_text, settings), embedding_model=settings.ollama_embedding_model, status="embedded")
            db.add(record)
            chunk_records.append(record)
        document.status = "embedded"
        _audit(db, user.id, project.organization_id, "knowledge.document.ingested", "success", request.headers.get("x-request-id"), details={"document_id": str(document.id), "chunk_count": len(chunk_records), "embedding_model": settings.ollama_embedding_model}, project_id=project.id, target_type="knowledge_document", target_id=str(document.id))
        db.commit()
    except EmbeddingProviderError as error:
        document.status = "failed"
        document.error_message = f"{type(error).__name__}: embedding provider unavailable"
        _audit(db, user.id, project.organization_id, "knowledge.document.ingestion_failed", "failure", request.headers.get("x-request-id"), details={"document_id": str(document.id), "reason": "embedding_provider_unavailable"}, project_id=project.id, target_type="knowledge_document", target_id=str(document.id))
        db.commit()
        raise HTTPException(status_code=503, detail="Embedding provider unavailable")
    return {"id": str(document.id), "project_id": str(project.id), "source_type": document.source_type, "source_reference": document.source_reference, "status": document.status, "chunk_count": len(chunk_records), "content_hash": document.content_hash}

@app.post("/api/v1/projects/{project_id}/knowledge/search", tags=["knowledge"])
def search_knowledge(project_id: str, payload: KnowledgeSearchRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    if not settings.rag_enabled:
        raise HTTPException(status_code=503, detail="RAG is not enabled")
    project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    try:
        top_k = payload.top_k or settings.rag_top_k
        results = search_knowledge_chunks(db, project.id, payload.query, top_k, settings)
    except EmbeddingProviderError:
        _audit(db, user.id, project.organization_id, "knowledge.search.failed", "failure", request.headers.get("x-request-id"), details={"reason": "embedding_provider_unavailable"}, project_id=project.id, target_type="knowledge_search")
        db.commit()
        raise HTTPException(status_code=503, detail="Embedding provider unavailable")
    _audit(db, user.id, project.organization_id, "knowledge.search.completed", "success", request.headers.get("x-request-id"), details={"result_count": len(results), "top_k": top_k, "embedding_model": settings.ollama_embedding_model}, project_id=project.id, target_type="knowledge_search")
    db.commit()
    return {"project_id": str(project.id), "results": results, "top_k": top_k, "embedding_model": settings.ollama_embedding_model}

@app.get("/api/v1/organizations/{organization_id}/members", tags=["organizations"])
def list_organization_members(organization_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    organization = _require_org_admin(db, user, organization_id)
    members = db.scalars(select(OrganizationMember).where(OrganizationMember.organization_id == organization.id)).all()
    return {"members": [{"user_id": str(member.user_id), "email": member.user.email, "role": member.role} for member in members]}

@app.post("/api/v1/organizations/{organization_id}/members", status_code=201, tags=["organizations"])
def add_organization_member(organization_id: str, payload: OrganizationMemberChange, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    organization = _require_org_admin(db, user, organization_id)
    member_user = db.scalar(select(User).where(User.email_normalized == payload.email.strip().lower()))
    if not member_user:
        raise HTTPException(status_code=404, detail="User not found")
    membership = db.scalar(select(OrganizationMember).where(OrganizationMember.organization_id == organization.id, OrganizationMember.user_id == member_user.id))
    if membership:
        membership.role = payload.role.value
    else:
        membership = OrganizationMember(organization_id=organization.id, user_id=member_user.id, role=payload.role.value)
        db.add(membership)
    _audit(db, user.id, organization.id, "organization.member.updated", "success", details={"member_id": str(member_user.id), "role": payload.role.value})
    db.commit()
    return {"organization_id": str(organization.id), "user_id": str(member_user.id), "role": payload.role.value}

@app.post("/api/v1/projects", status_code=201, tags=["projects"])
def create_project(payload: ProjectCreate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    if payload.organization_id:
        organization_id = payload.organization_id
        is_admin = db.scalar(select(OrganizationMember.id).where(OrganizationMember.organization_id == organization_id, OrganizationMember.user_id == user.id, OrganizationMember.role == Role.ADMIN.value))
        if not is_admin:
            _audit(db, user.id, organization_id, "authorization.denied", "rejected", details={"action": "project:create"})
            db.commit()
            raise HTTPException(status_code=403, detail="Organization admin permission required")
    else:
        organization_id = db.scalar(select(OrganizationMember.organization_id).where(OrganizationMember.user_id == user.id, OrganizationMember.role == Role.ADMIN.value))
    if not organization_id:
        raise HTTPException(status_code=403, detail="Organization admin permission required")
    if not db.get(Organization, organization_id):
        raise HTTPException(status_code=404, detail="Organization not found")
    project = Project(organization_id=organization_id, name=payload.name.strip(), slug=_slug(payload.name), repository_url=payload.repository_url)
    db.add(project); db.flush()
    db.add(ProjectMember(project_id=project.id, user_id=user.id, role=Role.ADMIN))
    _audit(db, user.id, organization_id, "project.created", "success", details={"project_id": str(project.id)}, project_id=project.id)
    db.commit()
    return {"id": str(project.id), "name": project.name, "slug": project.slug, "repository_url": project.repository_url, "organization_id": str(project.organization_id)}

@app.post("/api/v1/projects/{project_id}/members", status_code=201, tags=["projects"])
def add_project_member(project_id: str, payload: MemberAdd, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, {Role.ADMIN})
    member = db.scalar(select(User).where(User.email_normalized == payload.email.strip().lower()))
    if not member:
        raise HTTPException(status_code=404, detail="User not found")
    if not db.scalar(select(OrganizationMember.id).where(OrganizationMember.organization_id == project.organization_id, OrganizationMember.user_id == member.id)):
        raise HTTPException(status_code=400, detail="User must belong to the organization before project membership can be granted")
    existing = db.scalar(select(ProjectMember).where(ProjectMember.project_id == project.id, ProjectMember.user_id == member.id))
    if existing:
        existing.role = payload.role.value
    else:
        db.add(ProjectMember(project_id=project.id, user_id=member.id, role=payload.role.value))
    _audit(db, user.id, project.organization_id, "project.member.updated", "success", details={"project_id": str(project.id), "member_id": str(member.id), "role": payload.role.value}, project_id=project.id)
    db.commit()
    return {"project_id": str(project.id), "user_id": str(member.id), "role": payload.role.value}

@app.get("/api/v1/projects/{project_id}/audit", tags=["projects"])
def project_audit(project_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, {Role.ADMIN, Role.REVIEWER})
    base_query = select(AuditEvent).where(AuditEvent.project_id == project.id)
    total = db.scalar(select(func.count()).select_from(base_query.subquery())) or 0
    events = db.scalars(base_query.order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc()).offset(offset).limit(limit)).all()
    return {"events": [{"id": str(event.id), "action": event.action, "outcome": event.outcome, "actor_user_id": str(event.actor_user_id) if event.actor_user_id else None, "target_type": event.target_type, "target_id": event.target_id, "request_id": event.request_id, "created_at": event.created_at} for event in events], "total": int(total), "limit": limit, "offset": offset}

@app.post("/api/v1/projects/{project_id}/api-keys", status_code=201, tags=["telemetry"])
def create_api_key(project_id: str, payload: ApiKeyCreate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, {Role.ADMIN})
    service = None
    if payload.service_id:
        service = db.get(Service, payload.service_id)
        if not service or service.project_id != project.id:
            raise HTTPException(status_code=400, detail="Source service does not belong to this project")
    if payload.expires_at and payload.expires_at <= datetime.now(timezone.utc):
        raise HTTPException(status_code=400, detail="API key expiration must be in the future")
    raw = f"sfk_{secrets.token_urlsafe(36)}"
    record = ApiKey(project_id=project.id, service_id=service.id if service else None, created_by_user_id=user.id, name=payload.name.strip(), key_prefix=raw[:12], key_hash=_api_key_hash(raw), expires_at=payload.expires_at)
    db.add(record)
    _audit(db, user.id, project.organization_id, "telemetry.api_key.created", "success", details={"key_id": str(record.id), "key_prefix": record.key_prefix, "service_id": str(service.id) if service else None}, project_id=project.id, target_type="api_key", target_id=str(record.id))
    db.commit()
    return {"id": str(record.id), "name": record.name, "key_prefix": record.key_prefix, "service_id": str(record.service_id) if record.service_id else None, "expires_at": record.expires_at, "api_key": raw}

@app.post("/api/v1/api-keys/{key_id}/revoke", tags=["telemetry"])
def revoke_api_key(key_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    record = db.get(ApiKey, key_id)
    if not record:
        raise HTTPException(status_code=404, detail="API key not found")
    project, _ = _project_access(db, user, str(record.project_id), {Role.ADMIN})
    if record.revoked_at is None:
        record.revoked_at = datetime.now(timezone.utc)
    _audit(db, user.id, project.organization_id, "telemetry.api_key.revoked", "success", details={"key_id": str(record.id), "key_prefix": record.key_prefix}, project_id=project.id, target_type="api_key", target_id=str(record.id))
    db.commit()
    return {"id": str(record.id), "revoked": True}

@app.post("/api/v1/projects/{project_id}/telemetry/{event_type}", status_code=201, tags=["telemetry"])
def ingest_telemetry(project_id: str, event_type: str, payload: TelemetryIngest, authorization: str | None = Header(default=None), x_api_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> dict:
    user, api_key = _telemetry_principal(project_id, authorization, x_api_key, db)
    if api_key:
        project = db.get(Project, project_id)
        if api_key.service_id and str(payload.service_id) != str(api_key.service_id):
            _audit(db, None, project.organization_id, "telemetry.api_key.scope_denied", "rejected", details={"key_id": str(api_key.id), "service_id": payload.service_id}, project_id=project.id)
            db.commit()
            raise HTTPException(status_code=403, detail="Telemetry API key is scoped to a different service")
    else:
        project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN, Role.DEVELOPER))
    if event_type not in {"logs", "metrics", "business"}:
        raise HTTPException(status_code=400, detail="Unsupported telemetry event type")
    if payload.service_id:
        service = db.get(Service, payload.service_id)
        if not service or str(service.project_id) != str(project.id):
            raise HTTPException(status_code=400, detail="Source service does not belong to this project")
    event = TelemetryEvent(project_id=project.id, service_id=payload.service_id, event_type=event_type, severity=payload.severity, deduplication_key=payload.deduplication_key, correlation_id=payload.correlation_id, payload=payload.payload, occurred_at=payload.occurred_at or datetime.now(timezone.utc))
    db.add(event)
    try:
        db.flush()
    except IntegrityError as error:
        db.rollback()
        if "uq_telemetry_dedup" in str(error):
            raise HTTPException(status_code=409, detail="Duplicate telemetry event")
        raise
    incident_id = None
    if payload.severity.lower() in {"error", "critical", "fatal"}:
        incident = db.scalar(select(Incident).where(Incident.project_id == project.id, Incident.fingerprint == payload.deduplication_key).with_for_update())
        if incident:
            incident.last_seen_at = event.occurred_at
            if incident.status == "resolved":
                incident.status = "reopened"
            db.add(IncidentEvent(incident_id=incident.id, event_type="telemetry_seen", actor_user_id=user.id if user else None, details={"event_id": str(event.id)}))
        else:
            message = payload.payload.get("message") or f"{event_type} failure detected"
            incident = Incident(project_id=project.id, service_id=payload.service_id, title=str(message)[:255], severity=payload.severity, fingerprint=payload.deduplication_key, first_seen_at=event.occurred_at, last_seen_at=event.occurred_at)
            db.add(incident)
            db.flush()
            db.add(IncidentEvent(incident_id=incident.id, event_type="created_from_telemetry", actor_user_id=user.id if user else None, details={"event_id": str(event.id)}))
        incident_id = str(incident.id)
        _audit(db, user.id if user else None, project.organization_id, "incident.created_from_telemetry", "success", details={"incident_id": incident_id, "event_id": str(event.id)}, project_id=project.id, target_type="incident", target_id=incident_id)
    _audit(db, user.id if user else None, project.organization_id, "telemetry.ingested", "success", details={"event_type": event_type, "event_id": str(event.id), "api_key_id": str(api_key.id) if api_key else None}, project_id=project.id, target_type="telemetry_event", target_id=str(event.id))
    if api_key:
        api_key.last_used_at = datetime.now(timezone.utc)
    db.commit()
    _metric(TELEMETRY_EVENTS, event_type, "accepted")
    if incident_id:
        _metric(INCIDENT_EVENTS, "created_from_telemetry", "success")
    return {"event_id": str(event.id), "project_id": str(project.id), "source_service": payload.service_id, "event_type": event_type, "occurred_at": event.occurred_at, "severity": event.severity, "payload": event.payload, "correlation_id": event.correlation_id, "deduplication_key": event.deduplication_key, "incident_id": incident_id}

@app.post("/api/v1/projects/{project_id}/events/logs", status_code=201, tags=["telemetry"])
def ingest_logs(project_id: str, payload: TelemetryIngest, authorization: str | None = Header(default=None), x_api_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> dict:
    return ingest_telemetry(project_id, "logs", payload, authorization, x_api_key, db)

@app.post("/api/v1/projects/{project_id}/events/metrics", status_code=201, tags=["telemetry"])
def ingest_metrics(project_id: str, payload: TelemetryIngest, authorization: str | None = Header(default=None), x_api_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> dict:
    return ingest_telemetry(project_id, "metrics", payload, authorization, x_api_key, db)

@app.post("/api/v1/projects/{project_id}/events/business", status_code=201, tags=["telemetry"])
def ingest_business_events(project_id: str, payload: TelemetryIngest, authorization: str | None = Header(default=None), x_api_key: str | None = Header(default=None), db: Session = Depends(get_db)) -> dict:
    return ingest_telemetry(project_id, "business", payload, authorization, x_api_key, db)

@app.post("/api/v1/projects/{project_id}/incidents", status_code=201, tags=["incidents"])
def create_incident(project_id: str, payload: IncidentCreate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN, Role.DEVELOPER))
    incident = db.scalar(select(Incident).where(Incident.project_id == project.id, Incident.fingerprint == payload.fingerprint).with_for_update())
    deduplicated = incident is not None
    if incident:
        incident.last_seen_at = datetime.now(timezone.utc)
        if incident.status == "resolved":
            incident.status = "reopened"
        incident.severity = payload.severity
        db.add(IncidentEvent(incident_id=incident.id, event_type="deduplicated", actor_user_id=user.id, details={"source": "api"}))
        action = "incident.deduplicated"
    else:
        incident = Incident(project_id=project.id, service_id=payload.service_id, title=payload.title, severity=payload.severity, fingerprint=payload.fingerprint)
        db.add(incident)
        db.flush()
        db.add(IncidentEvent(incident_id=incident.id, event_type="created", actor_user_id=user.id, details={"source": "api"}))
        action = "incident.created"
    _audit(db, user.id, project.organization_id, action, "success", details={"incident_id": str(incident.id), "deduplicated": deduplicated}, project_id=project.id, target_type="incident", target_id=str(incident.id))
    db.commit()
    _metric(INCIDENT_EVENTS, "deduplicated" if deduplicated else "created", "success")
    return {"id": str(incident.id), "project_id": str(project.id), "status": incident.status, "severity": incident.severity, "title": incident.title, "deduplicated": deduplicated}

@app.get("/api/v1/projects/{project_id}/incidents", tags=["incidents"])
def list_incidents(project_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    base_query = select(Incident).where(Incident.project_id == project.id)
    total = db.scalar(select(func.count()).select_from(base_query.subquery())) or 0
    incidents = db.scalars(base_query.order_by(Incident.created_at.desc(), Incident.id.desc()).offset(offset).limit(limit)).all()
    return {"incidents": [{"id": str(i.id), "title": i.title, "severity": i.severity, "status": i.status, "fingerprint": i.fingerprint} for i in incidents], "total": int(total), "limit": limit, "offset": offset}

@app.get("/api/v1/incidents/{incident_id}", tags=["incidents"])
def get_incident(incident_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    _project_access(db, user, str(incident.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    events = db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id == incident.id).order_by(IncidentEvent.created_at.asc())).all()
    return {"id": str(incident.id), "project_id": str(incident.project_id), "title": incident.title, "severity": incident.severity, "status": incident.status, "fingerprint": incident.fingerprint, "first_seen_at": incident.first_seen_at, "last_seen_at": incident.last_seen_at, "events": [{"id": str(event.id), "event_type": event.event_type, "created_at": event.created_at, "details": event.details} for event in events]}

@app.patch("/api/v1/incidents/{incident_id}/status", tags=["incidents"])
def update_incident_status(incident_id: str, payload: IncidentStatusChange, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident = db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    project, _ = _project_access(db, user, str(incident.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER))
    incident.status = payload.status
    incident.updated_at = datetime.now(timezone.utc)
    db.add(IncidentEvent(incident_id=incident.id, event_type="status_changed", actor_user_id=user.id, details={"status": payload.status}))
    _audit(db, user.id, project.organization_id, "incident.status_updated", "success", details={"incident_id": str(incident.id), "status": payload.status}, project_id=project.id)
    db.commit()
    return {"id": str(incident.id), "status": incident.status}

@app.get("/api/v1/incidents/{incident_id}/timeline", tags=["investigation"])
def incident_timeline(incident_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    # Keep the four timeline sources in one database-level ordered relation.
    # This avoids loading an unbounded incident history into API memory before
    # applying offset/limit and preserves audit events in the same ordering.
    timeline_cte = """
        SELECT id::text AS id, event_type, source, source_id, summary,
               correlation_id, occurred_at, created_at
        FROM incident_timeline_entries
        WHERE incident_id = CAST(:incident_id AS uuid)
        UNION ALL
        SELECT id::text, event_type, 'incident_event', id::text,
               COALESCE(details, '{}'::json), NULL, created_at, created_at
        FROM incident_events
        WHERE incident_id = CAST(:incident_id AS uuid)
        UNION ALL
        SELECT id::text, event_type, 'telemetry', id::text,
               json_build_object('severity', severity, 'payload', payload),
               correlation_id, occurred_at, created_at
        FROM telemetry_events
        WHERE project_id = CAST(:project_id AS uuid)
          AND deduplication_key = :fingerprint
        UNION ALL
        SELECT id::text, action, 'audit', target_id,
               COALESCE(details, '{}'::json), NULL, created_at, created_at
        FROM audit_events
        WHERE project_id = CAST(:project_id AS uuid)
          AND target_id = CAST(:incident_id AS text)
    """
    params = {"incident_id": str(incident.id), "project_id": str(project.id), "fingerprint": incident.fingerprint}
    total = db.execute(text(f"SELECT COUNT(*) FROM ({timeline_cte}) AS timeline"), params).scalar_one()  # nosec B608 - static SQL shape; values are bound parameters
    rows = db.execute(
        text(  # nosec B608 - static SQL shape; values are bound parameters
            f"SELECT id, event_type, source, source_id, summary, correlation_id, occurred_at, created_at "  # nosec B608
            f"FROM ({timeline_cte}) AS timeline "
            "ORDER BY occurred_at ASC, created_at ASC, id ASC OFFSET :offset LIMIT :limit"
        ),
        {**params, "offset": offset, "limit": limit},
    ).mappings().all()
    result = [
        {
            "id": row["id"],
            "event_type": row["event_type"],
            "source": row["source"],
            "source_id": row["source_id"],
            "summary": _redact_evidence(row["summary"] or {}),
            "correlation_id": row["correlation_id"],
            "occurred_at": row["occurred_at"],
            "created_at": row["created_at"],
        }
        for row in rows
    ]
    return {"entries": result, "limit": limit, "offset": offset, "total": int(total)}

@app.get("/api/v1/incidents/{incident_id}/evidence", tags=["investigation"])
def incident_evidence(incident_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    now = datetime.now(timezone.utc)
    query = select(EvidenceItem).where(EvidenceItem.incident_id == incident.id, (EvidenceItem.expires_at.is_(None) | (EvidenceItem.expires_at > now))).order_by(EvidenceItem.occurred_at.asc())
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(query.offset(offset).limit(limit)).all()
    result = [{"id": str(item.id), "source_type": item.source_type, "source_reference": item.source_reference, "content_hash": item.content_hash, "content": item.content, "correlation_id": item.correlation_id, "occurred_at": item.occurred_at, "collected_at": item.collected_at, "retention_state": item.retention_state, "expires_at": item.expires_at} for item in items]
    return {"evidence": result, "limit": limit, "offset": offset, "total": total}

@app.post("/api/v1/incidents/{incident_id}/evidence", status_code=201, tags=["investigation"])
def add_incident_evidence(incident_id: str, payload: EvidenceCreate, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER))
    redacted = _redact_evidence(payload.content)
    canonical = json.dumps(redacted, sort_keys=True, separators=(",", ":"), default=str)
    content_hash = hashlib.sha256(canonical.encode()).hexdigest()
    existing = db.scalar(select(EvidenceItem).where(EvidenceItem.project_id == project.id, EvidenceItem.source_reference == payload.source_reference, EvidenceItem.content_hash == content_hash))
    if existing:
        return {"id": str(existing.id), "content_hash": existing.content_hash, "deduplicated": True}
    occurred_at = payload.occurred_at or datetime.now(timezone.utc)
    item = EvidenceItem(project_id=project.id, incident_id=incident.id, created_by_user_id=user.id, source_type=payload.source_type, source_reference=payload.source_reference, content_hash=content_hash, content=redacted, correlation_id=payload.correlation_id, occurred_at=occurred_at, expires_at=datetime.now(timezone.utc) + timedelta(days=settings.evidence_retention_days))
    db.add(item); db.flush()
    db.add(TimelineEntry(incident_id=incident.id, event_type="evidence_collected", source=payload.source_type, source_id=str(item.id), summary={"source_reference": payload.source_reference, "content_hash": content_hash}, correlation_id=payload.correlation_id, occurred_at=item.occurred_at))
    _auto_ingest_knowledge(
        db,
        project=project,
        user=user,
        source_type="incident_evidence",
        source_reference=f"incident/{incident.id}/evidence/{item.id}",
        content=json.dumps(redacted, sort_keys=True, default=str),
        title=f"Evidence: {payload.source_reference}",
        metadata={"incident_id": str(incident.id), "evidence_id": str(item.id), "source_type": payload.source_type},
        request_id=request.headers.get("x-request-id"),
    )
    _audit(db, user.id, project.organization_id, "investigation.evidence.created", "success", request_id=request.headers.get("x-request-id"), details={"evidence_id": str(item.id), "content_hash": content_hash}, project_id=project.id, target_type="evidence", target_id=str(item.id))
    db.commit()
    return {"id": str(item.id), "content_hash": content_hash, "deduplicated": False}

@app.post("/api/v1/incidents/{incident_id}/notes", status_code=201, tags=["investigation"])
def add_investigation_note(incident_id: str, payload: InvestigationNoteCreate, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER))
    note = InvestigationNote(incident_id=incident.id, project_id=project.id, author_user_id=user.id, body=payload.body.strip())
    db.add(note); db.flush()
    _auto_ingest_knowledge(
        db,
        project=project,
        user=user,
        source_type="investigation_note",
        source_reference=f"incident/{incident.id}/note/{note.id}",
        content=note.body,
        title=f"Investigation note for incident {incident.id}",
        metadata={"incident_id": str(incident.id), "note_id": str(note.id)},
        request_id=request.headers.get("x-request-id"),
    )
    _audit(db, user.id, project.organization_id, "investigation.note.created", "success", request_id=request.headers.get("x-request-id"), details={"note_id": str(note.id)}, project_id=project.id, target_type="investigation_note", target_id=str(note.id))
    db.commit()
    return {"id": str(note.id), "body": note.body, "author_user_id": str(user.id), "created_at": note.created_at}

@app.get("/api/v1/incidents/{incident_id}/notes", tags=["investigation"])
def list_investigation_notes(incident_id: str, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    query = select(InvestigationNote).where(InvestigationNote.incident_id == incident.id).order_by(InvestigationNote.created_at.asc())
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    notes = db.scalars(query.offset(offset).limit(limit)).all()
    result = [{"id": str(note.id), "body": note.body, "author_user_id": str(note.author_user_id), "version": note.version, "created_at": note.created_at} for note in notes]
    return {"notes": result, "limit": limit, "offset": offset, "total": total}

@app.patch("/api/v1/incidents/{incident_id}/assignment", tags=["investigation"])
def assign_investigation(incident_id: str, payload: AssignmentChange, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN))
    assignee = db.get(User, payload.assignee_user_id)
    if not assignee or not db.scalar(select(OrganizationMember.id).where(OrganizationMember.organization_id == project.organization_id, OrganizationMember.user_id == assignee.id)):
        raise HTTPException(status_code=400, detail="Assignee must belong to the project organization")
    assignment = db.scalar(select(InvestigationAssignment).where(InvestigationAssignment.incident_id == incident.id))
    if assignment:
        assignment.assignee_user_id = assignee.id; assignment.status = payload.status
    else:
        assignment = InvestigationAssignment(incident_id=incident.id, project_id=project.id, assignee_user_id=assignee.id, status=payload.status)
        db.add(assignment)
    _audit(db, user.id, project.organization_id, "investigation.assignment.updated", "success", details={"assignment_id": str(assignment.id), "assignee_user_id": str(assignee.id), "status": payload.status}, project_id=project.id, target_type="assignment", target_id=str(assignment.id))
    db.commit()
    return {"id": str(assignment.id), "incident_id": str(incident.id), "assignee_user_id": str(assignee.id), "status": assignment.status}

@app.post("/api/v1/projects/{project_id}/repositories", status_code=201, tags=["repositories"])
def connect_repository(project_id: str, payload: RepositoryCreate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN))
    if db.scalar(select(Repository).where(Repository.project_id == project.id, Repository.url == payload.url.strip())):
        raise HTTPException(status_code=409, detail="Repository is already connected to this project")
    repository = Repository(project_id=project.id, connected_by_user_id=user.id, url=payload.url.strip(), provider=payload.provider.strip().lower(), default_branch=payload.default_branch.strip(), credentials_secret_ref=payload.credentials_secret_ref)
    db.add(repository); db.flush()
    _audit(db, user.id, project.organization_id, "repository.connected", "success", details={"repository_id": str(repository.id), "url": repository.url}, project_id=project.id, target_type="repository", target_id=str(repository.id))
    db.commit()
    return {"id": str(repository.id), "project_id": str(project.id), "url": repository.url, "provider": repository.provider, "default_branch": repository.default_branch, "status": repository.status, "credentials_configured": bool(repository.credentials_secret_ref)}

@app.get("/api/v1/projects/{project_id}/repositories", tags=["repositories"])
def list_repositories(project_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    project, _ = _project_access(db, user, project_id, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    repositories = db.scalars(select(Repository).where(Repository.project_id == project.id).order_by(Repository.created_at.desc())).all()
    return {"repositories": [{"id": str(item.id), "url": item.url, "provider": item.provider, "default_branch": item.default_branch, "status": item.status, "last_commit_sha": item.last_commit_sha, "last_synced_at": item.last_synced_at} for item in repositories]}

@app.get("/api/v1/repositories/{repository_id}/files", tags=["repositories"])
def list_repository_files(repository_id: str, path_prefix: str | None = None, limit: int = Query(default=100, ge=1, le=500), offset: int = Query(default=0, ge=0), user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    repository = db.get(Repository, repository_id)
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")
    project, _ = _project_access(db, user, str(repository.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    snapshot = db.scalar(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repository.id, RepositorySnapshot.status == "completed").order_by(RepositorySnapshot.created_at.desc()))
    if not snapshot:
        return {"repository_id": str(repository.id), "snapshot_id": None, "files": [], "total": 0, "limit": limit, "offset": offset}
    query = select(RepositoryFile).where(RepositoryFile.project_id == project.id, RepositoryFile.snapshot_id == snapshot.id)
    if path_prefix:
        query = query.where(RepositoryFile.path.startswith(path_prefix.strip().replace("\\", "/")))
    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    files = db.scalars(query.order_by(RepositoryFile.path.asc()).offset(offset).limit(limit)).all()
    return {"repository_id": str(repository.id), "snapshot_id": str(snapshot.id), "files": [{"path": item.path, "language": item.language, "size_bytes": item.size_bytes, "content_hash": item.content_hash, "symbols": item.symbols, "dependencies": item.dependencies} for item in files], "total": int(total), "limit": limit, "offset": offset}

@app.post("/api/v1/repositories/{repository_id}/code-search", tags=["repositories"])
def search_repository_code(repository_id: str, payload: RepositoryCodeSearchRequest, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    repository = db.get(Repository, repository_id)
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")
    project, _ = _project_access(db, user, str(repository.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    snapshot = db.scalar(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repository.id, RepositorySnapshot.status == "completed").order_by(RepositorySnapshot.created_at.desc()))
    if not snapshot:
        return {"repository_id": str(repository.id), "snapshot_id": None, "query": payload.query, "results": []}
    needle = payload.query.strip()
    query = select(RepositoryFile).where(
        RepositoryFile.project_id == project.id,
        RepositoryFile.snapshot_id == snapshot.id,
        or_(RepositoryFile.path.ilike(f"%{needle}%"), RepositoryFile.content.ilike(f"%{needle}%")),
    )
    files = db.scalars(query.order_by(RepositoryFile.path.asc()).limit(payload.limit)).all()
    results = []
    for item in files:
        path_match = needle.lower() in item.path.lower()
        results.append({"path": item.path, "language": item.language, "content_hash": item.content_hash, "symbols": item.symbols, "dependencies": item.dependencies, "confidence": 0.95 if path_match else 0.7})
    return {"repository_id": str(repository.id), "snapshot_id": str(snapshot.id), "query": needle, "results": results}

@app.get("/api/v1/repositories/{repository_id}/dependency-graph", tags=["repositories"])
def repository_dependency_graph(repository_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    repository = db.get(Repository, repository_id)
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")
    project, _ = _project_access(db, user, str(repository.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    snapshot = db.scalar(select(RepositorySnapshot).where(RepositorySnapshot.repository_id == repository.id, RepositorySnapshot.status == "completed").order_by(RepositorySnapshot.created_at.desc()))
    files = db.scalars(select(RepositoryFile).where(RepositoryFile.project_id == project.id, RepositoryFile.snapshot_id == snapshot.id).order_by(RepositoryFile.path.asc())).all() if snapshot else []
    return {"repository_id": str(repository.id), "snapshot_id": str(snapshot.id) if snapshot else None, "nodes": [{"path": item.path, "language": item.language} for item in files], "edges": [{"source": item.path, "dependency": dependency} for item in files for dependency in item.dependencies]}

@app.post("/api/v1/repositories/{repository_id}/sync", status_code=202, tags=["repositories"])
def request_repository_sync(repository_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    repository = db.get(Repository, repository_id)
    if not repository:
        raise HTTPException(status_code=404, detail="Repository not found")
    project, _ = _project_access(db, user, str(repository.project_id), _role_set(Role.ADMIN, Role.DEVELOPER))
    repository.status = "syncing"
    try:
        indexed = sync_repository(repository.url, repository.default_branch, _resolve_repository_secret(repository.credentials_secret_ref))
        snapshot = RepositorySnapshot(repository_id=repository.id, project_id=project.id, commit_sha=indexed["commit_sha"], status="completed", snapshot_metadata=indexed["metadata"])
        repository.status = "synced"
        repository.last_commit_sha = indexed["commit_sha"]
        repository.last_synced_at = datetime.now(timezone.utc)
    except (RepositorySyncError, OSError) as error:
        snapshot = RepositorySnapshot(repository_id=repository.id, project_id=project.id, commit_sha="unknown", status="failed", snapshot_metadata={"source": "controlled_sync"}, error_message=str(error)[:1000])
        repository.status = "sync_failed"
    db.add(snapshot); db.flush()
    if snapshot.status == "completed":
        for file_record in indexed.get("files", []):
            db.add(
                RepositoryFile(
                    snapshot_id=snapshot.id,
                    project_id=project.id,
                    path=file_record["path"],
                    language=file_record.get("language"),
                    size_bytes=int(file_record.get("size_bytes", 0)),
                    content_hash=file_record["content_hash"],
                    content=file_record.get("content"),
                    symbols=file_record.get("symbols", []),
                    dependencies=file_record.get("dependencies", []),
                )
            )
        db.flush()
    if snapshot.status == "completed":
        _auto_ingest_knowledge(
            db,
            project=project,
            user=user,
            source_type="repository_snapshot",
            source_reference=f"repository/{repository.id}/snapshot/{snapshot.id}",
            content=json.dumps(_redact_evidence(snapshot.snapshot_metadata), sort_keys=True, default=str),
            title=f"Repository snapshot {snapshot.commit_sha}",
            metadata={"repository_id": str(repository.id), "commit_sha": snapshot.commit_sha, "file_count": snapshot.snapshot_metadata.get("file_count", 0)},
            request_id=request.headers.get("x-request-id"),
            repository_snapshot_id=snapshot.id,
        )
    _audit(db, user.id, project.organization_id, "repository.sync.requested", "success" if snapshot.status == "completed" else "failure", details={"repository_id": str(repository.id), "snapshot_id": str(snapshot.id), "status": snapshot.status}, project_id=project.id, target_type="repository_snapshot", target_id=str(snapshot.id))
    db.commit()
    return {"repository_id": str(repository.id), "snapshot_id": str(snapshot.id), "status": snapshot.status, "commit_sha": snapshot.commit_sha, "metadata": snapshot.snapshot_metadata, "error": snapshot.error_message}

@app.get("/api/v1/incidents/{incident_id}/repository-context", tags=["repositories"])
def incident_repository_context(incident_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    repositories = db.scalars(select(Repository).where(Repository.project_id == project.id)).all()
    snapshots = db.scalars(select(RepositorySnapshot).where(RepositorySnapshot.project_id == project.id, RepositorySnapshot.status == "completed").order_by(RepositorySnapshot.created_at.desc())).all()
    evidence_sources = [evidence.source_reference.lower() for evidence in db.scalars(select(EvidenceItem).where(EvidenceItem.incident_id == incident.id)).all()]
    title_tokens = {token for token in re.findall(r"[a-z0-9_./-]+", incident.title.lower()) if len(token) > 3}
    candidates_by_path = {}
    indexed_files = db.scalars(
        select(RepositoryFile)
        .where(RepositoryFile.project_id == project.id, RepositoryFile.snapshot_id.in_([item.id for item in snapshots]))
    ).all() if snapshots else []
    files_by_snapshot = {}
    for file_record in indexed_files:
        files_by_snapshot.setdefault(str(file_record.snapshot_id), []).append(file_record)
    for item in snapshots:
        services = {str(service).lower() for service in item.snapshot_metadata.get("services", [])}
        records = files_by_snapshot.get(str(item.id))
        # Fall back to the original metadata index for snapshots created before
        # the repository_files migration or for lightweight test fixtures.
        if records:
            files = [{"path": record.path} for record in records]
        else:
            files = item.snapshot_metadata.get("files", [])
        for file in files:
            path = str(file.get("path", ""))
            lowered_path = path.lower()
            score = 0.0
            reasons = []
            if any(source and (source in lowered_path or Path(source).name in lowered_path) for source in evidence_sources):
                score += 0.75
                reasons.append("evidence source")
            matching_tokens = [token for token in title_tokens if token in lowered_path]
            if matching_tokens:
                score += min(0.2, 0.1 * len(matching_tokens))
                reasons.append("incident title")
            if any(service and service in lowered_path for service in services):
                score += 0.1
                reasons.append("service metadata")
            if score:
                key = (str(item.repository_id), path)
                candidate = {"path": path, "repository_id": str(item.repository_id), "reason": ", ".join(reasons), "confidence": round(min(score, 0.99), 2)}
                previous = candidates_by_path.get(key)
                if not previous or candidate["confidence"] > previous["confidence"]:
                    candidates_by_path[key] = candidate
    candidates = sorted(candidates_by_path.values(), key=lambda candidate: candidate["confidence"], reverse=True)
    return {"incident_id": str(incident.id), "repositories": [{"id": str(item.id), "url": item.url, "status": item.status, "last_commit_sha": item.last_commit_sha, "credentials_configured": bool(item.credentials_secret_ref)} for item in repositories], "candidates": candidates[:50]}

@app.post("/api/v1/incidents/{incident_id}/remediation-plans", status_code=201, tags=["remediation"])
def create_remediation_plan(incident_id: str, payload: RemediationPlanCreate, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER))
    repository = db.get(Repository, payload.repository_id) if payload.repository_id else None
    if repository and repository.project_id != project.id:
        raise HTTPException(status_code=400, detail="Repository does not belong to this project")
    if payload.evidence_ids:
        valid = set(str(item.id) for item in db.scalars(select(EvidenceItem).where(EvidenceItem.incident_id == incident.id, EvidenceItem.id.in_(payload.evidence_ids))).all())
        if not set(payload.evidence_ids).issubset(valid):
            raise HTTPException(status_code=400, detail="Every evidence ID must belong to this incident")
    plan = RemediationPlan(project_id=project.id, incident_id=incident.id, repository_id=repository.id if repository else None, created_by_user_id=user.id, title=payload.title.strip(), summary=payload.summary.strip(), risk=payload.risk, test_strategy=payload.test_strategy.strip(), rollback_strategy=payload.rollback_strategy.strip(), confidence=payload.confidence, evidence_ids=payload.evidence_ids)
    db.add(plan); db.flush()
    _audit(db, user.id, project.organization_id, "remediation.plan.created", "success", details={"plan_id": str(plan.id), "incident_id": str(incident.id)}, project_id=project.id, target_type="remediation_plan", target_id=str(plan.id))
    db.commit()
    return {"id": str(plan.id), "incident_id": str(plan.incident_id), "status": plan.status, "title": plan.title, "confidence": plan.confidence}

@app.get("/api/v1/incidents/{incident_id}/remediation-plans", tags=["remediation"])
def list_remediation_plans(incident_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    plans = db.scalars(select(RemediationPlan).where(RemediationPlan.incident_id == incident.id).order_by(RemediationPlan.created_at.desc())).all()
    return {"plans": [{"id": str(plan.id), "title": plan.title, "summary": plan.summary, "status": plan.status, "risk": plan.risk, "confidence": plan.confidence, "created_at": plan.created_at} for plan in plans]}

@app.patch("/api/v1/remediation-plans/{plan_id}/status", tags=["remediation"])
def update_remediation_status(plan_id: str, payload: RemediationStatusChange, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    plan = db.get(RemediationPlan, plan_id)
    if not plan:
        raise HTTPException(status_code=404, detail="Remediation plan not found")
    project, role = _project_access(db, user, str(plan.project_id), _role_set(Role.ADMIN, Role.REVIEWER))
    if payload.status == "approved" and role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Only administrators can approve remediation plans")
    plan.status = payload.status
    _audit(db, user.id, project.organization_id, "remediation.plan.status_updated", "success", details={"plan_id": str(plan.id), "status": payload.status}, project_id=project.id, target_type="remediation_plan", target_id=str(plan.id))
    db.commit()
    return {"id": str(plan.id), "status": plan.status}

@app.post("/api/v1/incidents/{incident_id}/remediation/analyze", status_code=201, tags=["remediation"])
def analyze_incident(incident_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER))
    context = build_incident_context(db, incident)
    rag_status = "disabled"
    rag_results = []
    if settings.rag_enabled:
        rag_query = f"{incident.title} severity {incident.severity} fingerprint {incident.fingerprint}"
        try:
            rag_results = search_knowledge_chunks(db, project.id, rag_query, settings.rag_top_k, settings)
            rag_status = "retrieved"
        except EmbeddingProviderError:
            rag_status = "unavailable_fallback"
    context["retrieved_knowledge"] = rag_results
    input_hash = hashlib.sha256(json.dumps(context, sort_keys=True).encode()).hexdigest()
    snapshot_id = context.get("repository", {}).get("snapshot_id")
    run = AnalysisRun(project_id=project.id, incident_id=incident.id, repository_snapshot_id=snapshot_id, requested_by_user_id=user.id, provider="ollama", model=settings.ollama_model, status="running", input_hash=input_hash, context_metadata={"evidence_count": len(context.get("evidence", [])), "timeline_count": len(context.get("timeline", [])), "knowledge_count": len(rag_results), "rag_status": rag_status, "has_repository_snapshot": bool(snapshot_id)}, started_at=datetime.now(timezone.utc))
    db.add(run)
    db.flush()
    try:
        run.result = generate_incident_analysis(context)
        run.status = "completed"
        run.completed_at = datetime.now(timezone.utc)
        _audit(db, user.id, project.organization_id, "remediation.analysis.completed", "success", request_id=request.headers.get("x-request-id"), details={"analysis_run_id": str(run.id), "input_hash": input_hash, "rag_status": rag_status, "knowledge_count": len(rag_results)}, project_id=project.id, target_type="analysis_run", target_id=str(run.id))
        db.commit()
    except Exception as error:
        run.status = "failed"
        run.error_message = f"{type(error).__name__}: analysis provider failed"
        run.completed_at = datetime.now(timezone.utc)
        _audit(db, user.id, project.organization_id, "remediation.analysis.failed", "failure", request_id=request.headers.get("x-request-id"), details={"analysis_run_id": str(run.id), "input_hash": input_hash}, project_id=project.id, target_type="analysis_run", target_id=str(run.id))
        db.commit()
        raise HTTPException(status_code=502, detail="Analysis provider unavailable")
    return {"id": str(run.id), "incident_id": str(incident.id), "status": run.status, "provider": run.provider, "model": run.model, "input_hash": run.input_hash, "result": run.result, "error": run.error_message}

@app.post("/api/v1/incidents/{incident_id}/remediation/analyze/async", status_code=202, tags=["remediation"])
def queue_incident_analysis(incident_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    """Queue analysis in PostgreSQL so Ollama never blocks the API request."""
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER))
    active_run = db.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.incident_id == incident.id, AnalysisRun.status.in_(["queued", "running"]))
        .order_by(AnalysisRun.created_at.desc())
    )
    if active_run:
        return {
            "id": str(active_run.id),
            "incident_id": str(incident.id),
            "status": active_run.status,
            "provider": active_run.provider,
            "model": active_run.model,
            "input_hash": active_run.input_hash,
            "result": None,
            "error": None,
            "deduplicated": True,
        }
    context = build_incident_context(db, incident)
    input_hash = hashlib.sha256(json.dumps(context, sort_keys=True, default=str).encode()).hexdigest()
    snapshot_id = context.get("repository", {}).get("snapshot_id")
    run = AnalysisRun(
        project_id=project.id,
        incident_id=incident.id,
        repository_snapshot_id=snapshot_id,
        requested_by_user_id=user.id,
        provider="ollama",
        model=settings.ollama_model,
        status="queued",
        input_hash=input_hash,
        input_context=context,
        context_metadata={
            "evidence_count": len(context.get("evidence", [])),
            "timeline_count": len(context.get("timeline", [])),
            "knowledge_count": 0,
            "rag_status": "queued",
            "has_repository_snapshot": bool(snapshot_id),
        },
    )
    db.add(run)
    db.flush()
    _audit(
        db,
        user.id,
        project.organization_id,
        "remediation.analysis.queued",
        "success",
        request_id=request.headers.get("x-request-id"),
        details={"analysis_run_id": str(run.id), "input_hash": input_hash},
        project_id=project.id,
        target_type="analysis_run",
        target_id=str(run.id),
    )
    db.commit()
    return {"id": str(run.id), "incident_id": str(incident.id), "status": run.status, "provider": run.provider, "model": run.model, "input_hash": run.input_hash, "result": None, "error": None, "deduplicated": False}

@app.get("/api/v1/analysis-runs/{run_id}", tags=["remediation"])
def get_analysis_run(run_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    _project_access(db, user, str(run.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    return {"id": str(run.id), "incident_id": str(run.incident_id), "status": run.status, "provider": run.provider, "model": run.model, "input_hash": run.input_hash, "context_metadata": run.context_metadata, "attempts": run.attempts, "result": run.result, "error": run.error_message, "started_at": run.started_at, "completed_at": run.completed_at}

def _proposal_text(result: dict, key: str, limit: int) -> str:
    value = result.get(key)
    if not isinstance(value, str) or not value.strip():
        raise HTTPException(status_code=422, detail=f"Analysis result is missing {key}")
    return value.strip()[:limit]

def _proposal_paths(result: dict) -> list[str]:
    values = result.get("candidate_paths")
    if not isinstance(values, list) or not values:
        raise HTTPException(status_code=422, detail="Analysis result must include candidate paths")
    paths = []
    for value in values[:50]:
        raw = value.get("path") if isinstance(value, dict) else value
        if not isinstance(raw, str):
            raise HTTPException(status_code=422, detail="Candidate paths must be strings")
        path = raw.strip().replace("\\", "/")
        if not path or path.startswith("/") or re.match(r"^[A-Za-z]:", path) or ".." in path.split("/") or re.search(r"(^|/)(\.env|.*(secret|credential|password|token|private.key).*)$", path, re.I):
            raise HTTPException(status_code=422, detail="Analysis result contains an unsafe candidate path")
        paths.append(path)
    return sorted(set(paths))

@app.post("/api/v1/analysis-runs/{run_id}/proposal", status_code=201, tags=["remediation"])
def create_remediation_proposal(run_id: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    run = db.get(AnalysisRun, run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Analysis run not found")
    project, _ = _project_access(db, user, str(run.project_id), _role_set(Role.ADMIN, Role.DEVELOPER))
    if run.status != "completed" or not isinstance(run.result, dict):
        raise HTTPException(status_code=409, detail="Only completed analysis runs can create proposals")
    snapshot = db.get(RepositorySnapshot, run.repository_snapshot_id) if run.repository_snapshot_id else None
    if not snapshot or snapshot.status != "completed":
        raise HTTPException(status_code=409, detail="A completed repository snapshot is required")
    result = run.result
    patch_diff = _proposal_text(result, "patch_diff", 200000)
    candidate_paths = _proposal_paths(result)
    confidence = result.get("confidence")
    if not isinstance(confidence, (int, float)) or not 0 <= confidence <= 1:
        raise HTTPException(status_code=422, detail="Analysis confidence must be between 0 and 1")
    risk = result.get("risk", "medium")
    if risk not in {"low", "medium", "high", "critical"}:
        raise HTTPException(status_code=422, detail="Analysis risk is invalid")
    patch_digest = hashlib.sha256(patch_diff.encode()).hexdigest()
    if db.scalar(select(RemediationProposal).where(RemediationProposal.analysis_run_id == run.id, RemediationProposal.patch_digest == patch_digest)):
        raise HTTPException(status_code=409, detail="A proposal already exists for this analysis run")
    proposal = RemediationProposal(project_id=project.id, incident_id=run.incident_id, analysis_run_id=run.id, repository_snapshot_id=snapshot.id, created_by_user_id=user.id, base_commit_sha=snapshot.commit_sha, patch_digest=patch_digest, candidate_paths=candidate_paths, patch_diff=patch_diff, rationale=_proposal_text(result, "rationale", 20000), test_strategy=_proposal_text(result, "test_strategy", 10000), rollback_strategy=_proposal_text(result, "rollback_strategy", 10000), risk=risk, confidence=float(confidence), status="draft")
    db.add(proposal); db.flush()
    _audit(db, user.id, project.organization_id, "remediation.proposal.created", "success", request_id=request.headers.get("x-request-id"), details={"proposal_id": str(proposal.id), "analysis_run_id": str(run.id), "patch_digest": patch_digest, "base_commit_sha": snapshot.commit_sha}, project_id=project.id, target_type="remediation_proposal", target_id=str(proposal.id))
    db.commit()
    return {"id": str(proposal.id), "incident_id": str(proposal.incident_id), "status": proposal.status, "base_commit_sha": proposal.base_commit_sha, "patch_digest": proposal.patch_digest, "candidate_paths": proposal.candidate_paths, "risk": proposal.risk, "confidence": proposal.confidence}

@app.get("/api/v1/remediation-proposals/{proposal_id}", tags=["remediation"])
def get_remediation_proposal(proposal_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    proposal = db.get(RemediationProposal, proposal_id)
    if not proposal:
        raise HTTPException(status_code=404, detail="Remediation proposal not found")
    _project_access(db, user, str(proposal.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    return {"id": str(proposal.id), "incident_id": str(proposal.incident_id), "status": proposal.status, "base_commit_sha": proposal.base_commit_sha, "patch_digest": proposal.patch_digest, "candidate_paths": proposal.candidate_paths, "patch_diff": proposal.patch_diff, "rationale": proposal.rationale, "test_strategy": proposal.test_strategy, "rollback_strategy": proposal.rollback_strategy, "risk": proposal.risk, "confidence": proposal.confidence, "approved_by_user_id": str(proposal.approved_by_user_id) if proposal.approved_by_user_id else None, "approved_at": proposal.approved_at, "approval_digest": proposal.approval_digest}

@app.patch("/api/v1/remediation-proposals/{proposal_id}/status", tags=["remediation"])
def update_remediation_proposal_status(proposal_id: str, payload: RemediationStatusChange, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    proposal = db.get(RemediationProposal, proposal_id)
    if not proposal:
        raise HTTPException(status_code=404, detail="Remediation proposal not found")
    project, role = _project_access(db, user, str(proposal.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER))
    if proposal.status in {"approved", "rejected", "superseded"}:
        raise HTTPException(status_code=409, detail="Proposal is already finalized")
    if payload.status == "review":
        if role not in {Role.ADMIN, Role.DEVELOPER} or proposal.status != "draft":
            raise HTTPException(status_code=403, detail="Only the proposal author or an administrator can submit it for review")
    elif payload.status in {"approved", "rejected"}:
        if role not in {Role.ADMIN, Role.REVIEWER}:
            raise HTTPException(status_code=403, detail="Only reviewers or administrators can decide a proposal")
        if proposal.created_by_user_id == user.id:
            raise HTTPException(status_code=403, detail="Proposal authors cannot approve or reject their own proposal")
        if proposal.status != "review":
            raise HTTPException(status_code=409, detail="Proposal must be in review before a decision")
    elif payload.status == "draft" and role != Role.ADMIN:
        raise HTTPException(status_code=403, detail="Only administrators can return a proposal to draft")
    else:
        raise HTTPException(status_code=403, detail="Invalid proposal status transition")
    proposal.status = payload.status
    if payload.status == "approved":
        approval_material = f"{proposal.id}:{proposal.patch_digest}:{proposal.base_commit_sha}:{user.id}"
        proposal.approval_digest = hashlib.sha256(approval_material.encode()).hexdigest()
        proposal.approved_by_user_id = user.id
        proposal.approved_at = datetime.now(timezone.utc)
    else:
        proposal.approval_digest = None
        proposal.approved_by_user_id = None
        proposal.approved_at = None
    _audit(db, user.id, project.organization_id, f"remediation.proposal.{payload.status}", "success", request_id=request.headers.get("x-request-id"), details={"proposal_id": str(proposal.id), "patch_digest": proposal.patch_digest, "approval_digest": proposal.approval_digest}, project_id=project.id, target_type="remediation_proposal", target_id=str(proposal.id))
    db.commit()
    return {"id": str(proposal.id), "status": proposal.status, "approval_digest": proposal.approval_digest, "approved_by_user_id": str(proposal.approved_by_user_id) if proposal.approved_by_user_id else None}

@app.post("/api/v1/remediation-proposals/{proposal_id}/execute", status_code=201, tags=["remediation"])
def execute_remediation_proposal(proposal_id: str, payload: ValidationExecutionRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    proposal = db.get(RemediationProposal, proposal_id)
    if not proposal:
        raise HTTPException(status_code=404, detail="Remediation proposal not found")
    project, _ = _project_access(db, user, str(proposal.project_id), _role_set(Role.ADMIN, Role.DEVELOPER))
    if proposal.status != "approved" or not proposal.approval_digest or not proposal.approved_by_user_id:
        raise HTTPException(status_code=409, detail="Only approved proposals can be executed")
    approval_material = f"{proposal.id}:{proposal.patch_digest}:{proposal.base_commit_sha}:{proposal.approved_by_user_id}"
    expected_digest = hashlib.sha256(approval_material.encode()).hexdigest()
    if not secrets.compare_digest(expected_digest, proposal.approval_digest):
        raise HTTPException(status_code=409, detail="Proposal approval digest is invalid")
    if payload.test_profile not in allowed_test_profiles():
        raise HTTPException(status_code=422, detail=f"Test profile is not allowlisted; choose one of {', '.join(allowed_test_profiles())}")
    snapshot = db.get(RepositorySnapshot, proposal.repository_snapshot_id) if proposal.repository_snapshot_id else None
    repository = db.get(Repository, snapshot.repository_id) if snapshot else None
    if not snapshot or not repository or snapshot.status != "completed":
        raise HTTPException(status_code=409, detail="A completed repository snapshot is required")
    execution = RemediationExecution(project_id=project.id, incident_id=proposal.incident_id, remediation_plan_id=proposal.remediation_plan_id, proposal_id=proposal.id, approved_by_user_id=proposal.approved_by_user_id, executed_by_user_id=user.id, status="running", approval_digest=proposal.approval_digest, command=payload.test_profile, workspace_metadata={"phase": "validation", "workspace_destroyed": False}, started_at=datetime.now(timezone.utc))
    db.add(execution); db.flush()
    timeout_seconds = min(payload.timeout_seconds, settings.execution_max_timeout_seconds)
    try:
        result = run_validation(repository.url, repository.default_branch, proposal.base_commit_sha, proposal.patch_diff, payload.test_profile, timeout_seconds, _resolve_repository_secret(repository.credentials_secret_ref))
        execution.status = result["status"]
        execution.exit_code = result["exit_code"]
        execution.stdout = result["stdout"]
        execution.stderr = result["stderr"]
        execution.command = result["command"]
        execution.workspace_metadata = result["workspace_metadata"]
    except (ValidationExecutionError, HTTPException) as error:
        execution.status = "failed"
        execution.stderr = f"{type(error).__name__}: validation execution failed"
        execution.workspace_metadata = {"workspace_destroyed": True, "base_commit_sha": proposal.base_commit_sha}
    execution.completed_at = datetime.now(timezone.utc)
    outcome = "success" if execution.status == "passed" else "failure"
    _audit(db, user.id, project.organization_id, "remediation.execution.completed", outcome, request_id=request.headers.get("x-request-id"), details={"execution_id": str(execution.id), "proposal_id": str(proposal.id), "status": execution.status, "test_profile": payload.test_profile}, project_id=project.id, target_type="remediation_execution", target_id=str(execution.id))
    db.commit()
    return {"id": str(execution.id), "proposal_id": str(proposal.id), "status": execution.status, "command": execution.command, "exit_code": execution.exit_code, "stdout": execution.stdout, "stderr": execution.stderr, "workspace_metadata": execution.workspace_metadata}

@app.get("/api/v1/remediation-executions/{execution_id}", tags=["remediation"])
def get_remediation_execution(execution_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    execution = db.get(RemediationExecution, execution_id)
    if not execution:
        raise HTTPException(status_code=404, detail="Remediation execution not found")
    _project_access(db, user, str(execution.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    return {"id": str(execution.id), "proposal_id": str(execution.proposal_id) if execution.proposal_id else None, "status": execution.status, "command": execution.command, "exit_code": execution.exit_code, "stdout": execution.stdout, "stderr": execution.stderr, "workspace_metadata": execution.workspace_metadata, "started_at": execution.started_at, "completed_at": execution.completed_at}

@app.post("/api/v1/incidents/{incident_id}/recovery/verify", status_code=201, tags=["recovery"])
def verify_incident_recovery(incident_id: str, payload: RecoveryVerificationRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER))
    existing = db.scalar(select(RecoveryRun).where(RecoveryRun.project_id == project.id, RecoveryRun.incident_id == incident.id, RecoveryRun.idempotency_key == payload.idempotency_key))
    if existing:
        checks = db.scalars(select(RecoveryCheck).where(RecoveryCheck.recovery_run_id == existing.id).order_by(RecoveryCheck.created_at.asc())).all()
        return {"id": str(existing.id), "incident_id": str(incident.id), "status": existing.status, "idempotent_replay": True, "result": existing.result, "checks": [{"name": check.name, "status": check.status, "observed": check.observed, "error": check.error_message} for check in checks]}
    execution = db.get(RemediationExecution, payload.execution_id)
    if not execution or execution.project_id != project.id or execution.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="Validation execution not found for this incident")
    run = RecoveryRun(project_id=project.id, incident_id=incident.id, proposal_id=None, execution_id=execution.id, requested_by_user_id=user.id, idempotency_key=payload.idempotency_key, status="running", verification_spec={"checks": ["validation_passed"]}, started_at=datetime.now(timezone.utc))
    db.add(run); db.flush()
    check_status, details, error_message = verify_validation_execution(execution)
    db.add(RecoveryCheck(recovery_run_id=run.id, project_id=project.id, name="validation_passed", check_type="remediation_execution", status=check_status, expected=details["expected"], observed=details["observed"], error_message=error_message, duration_ms=0))
    run.status = "passed" if check_status == "passed" else "failed"
    run.result = {"checks_passed": check_status == "passed", "ready_for_resolution": check_status == "passed", "execution_id": str(execution.id)}
    run.completed_at = datetime.now(timezone.utc)
    _audit(db, user.id, project.organization_id, "incident.recovery.verification_completed", "success" if run.status == "passed" else "failure", request_id=request.headers.get("x-request-id"), details={"recovery_run_id": str(run.id), "execution_id": str(execution.id), "status": run.status}, project_id=project.id, target_type="recovery_run", target_id=str(run.id))
    db.commit()
    return {"id": str(run.id), "incident_id": str(incident.id), "status": run.status, "result": run.result, "checks": [{"name": "validation_passed", "status": check_status, "observed": details["observed"], "error": error_message}]}

@app.get("/api/v1/incidents/{incident_id}/recovery-runs", tags=["recovery"])
def list_recovery_runs(incident_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, _, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    runs = db.scalars(select(RecoveryRun).where(RecoveryRun.incident_id == incident.id).order_by(RecoveryRun.created_at.desc())).all()
    return {"recovery_runs": [{"id": str(run.id), "status": run.status, "result": run.result, "created_at": run.created_at, "completed_at": run.completed_at} for run in runs]}

@app.get("/api/v1/recovery-runs/{recovery_run_id}", tags=["recovery"])
def get_recovery_run(recovery_run_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    run = db.get(RecoveryRun, recovery_run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Recovery run not found")
    _project_access(db, user, str(run.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    checks = db.scalars(select(RecoveryCheck).where(RecoveryCheck.recovery_run_id == run.id).order_by(RecoveryCheck.created_at.asc())).all()
    return {"id": str(run.id), "incident_id": str(run.incident_id), "status": run.status, "result": run.result, "error": run.error_message, "checks": [{"id": str(check.id), "name": check.name, "check_type": check.check_type, "status": check.status, "expected": check.expected, "observed": check.observed, "error": check.error_message} for check in checks], "started_at": run.started_at, "completed_at": run.completed_at}

@app.post("/api/v1/incidents/{incident_id}/replay", status_code=201, tags=["recovery"])
def replay_incident(incident_id: str, payload: ReplayRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    existing = db.scalar(select(ReplayRun).where(ReplayRun.project_id == project.id, ReplayRun.incident_id == incident.id, ReplayRun.idempotency_key == payload.idempotency_key))
    if existing:
        return {"id": str(existing.id), "incident_id": str(incident.id), "status": existing.status, "read_only": existing.read_only, "result": existing.result, "idempotent_replay": True}
    snapshot = build_replay_snapshot(db, incident)
    replay = ReplayRun(project_id=project.id, incident_id=incident.id, requested_by_user_id=user.id, idempotency_key=payload.idempotency_key, status="running", read_only=True, source_snapshot=snapshot, started_at=datetime.now(timezone.utc))
    db.add(replay); db.flush()
    replay.status = "passed"
    replay.result = {"read_only": True, "stages": ["incident", "evidence", "timeline", "analysis", "proposal", "execution", "recovery"], "counts": {key: len(value) for key, value in snapshot.items() if isinstance(value, list)}}
    replay.completed_at = datetime.now(timezone.utc)
    _audit(db, user.id, project.organization_id, "incident.replay.completed", "success", request_id=request.headers.get("x-request-id"), details={"replay_run_id": str(replay.id), "read_only": True}, project_id=project.id, target_type="replay_run", target_id=str(replay.id))
    db.commit()
    return {"id": str(replay.id), "incident_id": str(incident.id), "status": replay.status, "read_only": replay.read_only, "result": replay.result}

@app.get("/api/v1/replay-runs/{replay_run_id}", tags=["recovery"])
def get_replay_run(replay_run_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    replay = db.get(ReplayRun, replay_run_id)
    if not replay:
        raise HTTPException(status_code=404, detail="Replay run not found")
    _project_access(db, user, str(replay.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    return {"id": str(replay.id), "incident_id": str(replay.incident_id), "status": replay.status, "read_only": replay.read_only, "source_snapshot": replay.source_snapshot, "result": replay.result, "started_at": replay.started_at, "completed_at": replay.completed_at}

@app.post("/api/v1/recovery-runs/{recovery_run_id}/evaluate", tags=["recovery"])
def evaluate_recovery(recovery_run_id: str, payload: RecoveryEvaluationRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    recovery = db.get(RecoveryRun, recovery_run_id)
    if not recovery:
        raise HTTPException(status_code=404, detail="Recovery run not found")
    project, _ = _project_access(db, user, str(recovery.project_id), _role_set(Role.ADMIN, Role.REVIEWER))
    existing = db.scalar(select(EvaluationResult).where(EvaluationResult.recovery_run_id == recovery.id))
    if existing:
        return {"id": str(existing.id), "recovery_run_id": str(existing.recovery_run_id), "replay_run_id": str(existing.replay_run_id) if existing.replay_run_id else None, "status": existing.status, "scores": existing.scores, "summary": existing.summary, "idempotent_replay": True}
    replay = db.get(ReplayRun, payload.replay_run_id)
    if not replay or replay.project_id != recovery.project_id or replay.incident_id != recovery.incident_id:
        raise HTTPException(status_code=404, detail="Replay run not found for this recovery run")
    if recovery.status != "passed":
        raise HTTPException(status_code=409, detail="Recovery verification must pass before evaluation")
    if replay.status != "passed" or not replay.read_only:
        raise HTTPException(status_code=409, detail="A passed read-only replay is required before evaluation")
    evaluation = EvaluationResult(project_id=project.id, incident_id=recovery.incident_id, recovery_run_id=recovery.id, replay_run_id=replay.id, evaluated_by_user_id=user.id, status=payload.status, scores=payload.scores, summary=payload.summary)
    db.add(evaluation); db.flush()
    db.add(TimelineEntry(incident_id=recovery.incident_id, event_type="recovery_evaluated", source="recovery", source_id=str(evaluation.id), summary={"status": payload.status, "recovery_run_id": str(recovery.id), "replay_run_id": str(replay.id), "scores": payload.scores}, occurred_at=datetime.now(timezone.utc)))
    _audit(db, user.id, project.organization_id, "incident.recovery.evaluated", "success", request_id=request.headers.get("x-request-id"), details={"recovery_run_id": str(recovery.id), "replay_run_id": str(replay.id), "status": payload.status}, project_id=project.id, target_type="evaluation_result", target_id=str(evaluation.id))
    db.commit()
    return {"id": str(evaluation.id), "recovery_run_id": str(recovery.id), "replay_run_id": str(replay.id), "status": evaluation.status, "scores": evaluation.scores, "summary": evaluation.summary}

@app.get("/api/v1/recovery-runs/{recovery_run_id}/evaluation", tags=["recovery"])
def get_recovery_evaluation(recovery_run_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    recovery = db.get(RecoveryRun, recovery_run_id)
    if not recovery:
        raise HTTPException(status_code=404, detail="Recovery run not found")
    _project_access(db, user, str(recovery.project_id), _role_set(Role.ADMIN, Role.DEVELOPER, Role.REVIEWER, Role.VIEWER))
    evaluation = db.scalar(select(EvaluationResult).where(EvaluationResult.recovery_run_id == recovery.id))
    if not evaluation:
        raise HTTPException(status_code=404, detail="Recovery evaluation not found")
    return {"id": str(evaluation.id), "recovery_run_id": str(evaluation.recovery_run_id), "replay_run_id": str(evaluation.replay_run_id) if evaluation.replay_run_id else None, "status": evaluation.status, "scores": evaluation.scores, "summary": evaluation.summary, "evaluated_by_user_id": str(evaluation.evaluated_by_user_id) if evaluation.evaluated_by_user_id else None, "created_at": evaluation.created_at}

@app.post("/api/v1/incidents/{incident_id}/recovery/finalize", tags=["recovery"])
def finalize_incident_recovery(incident_id: str, payload: RecoveryFinalizeRequest, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)) -> dict:
    incident, project, _ = _incident_for_access(db, incident_id, user, _role_set(Role.ADMIN, Role.REVIEWER))
    recovery = db.get(RecoveryRun, payload.recovery_run_id)
    if not recovery or recovery.project_id != project.id or recovery.incident_id != incident.id:
        raise HTTPException(status_code=404, detail="Recovery run not found for this incident")
    evaluation = db.scalar(select(EvaluationResult).where(EvaluationResult.recovery_run_id == recovery.id))
    if not evaluation or evaluation.status != "accepted":
        raise HTTPException(status_code=409, detail="An accepted recovery evaluation is required")
    if incident.status == "resolved":
        return {"id": str(incident.id), "status": incident.status, "idempotent_replay": True}
    previous_status = incident.status
    incident.status = "resolved"
    incident.updated_at = datetime.now(timezone.utc)
    db.add(IncidentEvent(incident_id=incident.id, event_type="status_changed", actor_user_id=user.id, details={"status": "resolved", "reason": "recovery_finalized", "recovery_run_id": str(recovery.id), "evaluation_id": str(evaluation.id)}))
    db.add(TimelineEntry(incident_id=incident.id, event_type="recovery_finalized", source="recovery", source_id=str(recovery.id), summary={"previous_status": previous_status, "status": "resolved", "evaluation_id": str(evaluation.id)}, occurred_at=datetime.now(timezone.utc)))
    _audit(db, user.id, project.organization_id, "incident.recovery.finalized", "success", request_id=request.headers.get("x-request-id"), details={"recovery_run_id": str(recovery.id), "evaluation_id": str(evaluation.id), "previous_status": previous_status}, project_id=project.id, target_type="incident", target_id=str(incident.id))
    db.commit()
    return {"id": str(incident.id), "status": incident.status, "recovery_run_id": str(recovery.id), "evaluation_id": str(evaluation.id)}

@app.get("/api/v1/system/info", tags=["system"])
def system_info() -> dict:
    return {
        "environment": settings.app_env,
        "api_version": app.version,
        "model": settings.ollama_model,
        "dependencies": {"database": "configured", "valkey": "configured", "ollama": "optional"},
        "security": {
            "in_memory_auth": False,
            "in_memory_projects": False,
            "production_ready": False,
            "production_readiness": "requires_staging_and_external_dependency_validation",
        },
        "execution": {"backend": settings.execution_backend, "production_requires_container": True},
        "rag": {"enabled": settings.rag_enabled, "async_ingestion": settings.rag_async_ingestion},
    }

@app.get("/api/v1/model/status", tags=["system"])
async def model_status() -> dict:
    try:
        async with httpx.AsyncClient(timeout=2) as client:
            response = await client.get(f"{settings.ollama_base_url}/api/tags")
            response.raise_for_status()
            models = response.json().get("models", [])
            available = any(model.get("name") == settings.ollama_model for model in models)
            return {"available": available, "configured_model": settings.ollama_model, "models": models}
    except (httpx.HTTPError, ValueError):
        return {"available": False, "configured_model": settings.ollama_model, "reason": "Ollama is unavailable"}
