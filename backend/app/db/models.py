"""Every table in one place.

The blueprint's per-module `models.py` files would make 26 closely linked tables import each other in circles, so the
mapping lives here. Modules still talk to each other through `service.py`, not through ad-hoc joins.
"""

import uuid
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    Numeric,
    SmallInteger,
    String,
    Text,
    UniqueConstraint,
    text,
)  # fmt: skip
from sqlalchemy.dialects.postgresql import CHAR, CITEXT, INET, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase

from app.core.context import utcnow


class Base(DeclarativeBase):
    __mapper_args__ = {"eager_defaults": False}


def col(*args: Any, **kw: Any) -> Any:
    """`Any`, so that type checkers accept plain Python values on instances as well as SQL expressions on classes."""
    return Column(*args, **kw)


def uid(*args: Any, **kw: Any) -> Any:
    return Column(UUID(as_uuid=True), *args, **kw)


def pk() -> Any:
    return uid(primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()"))


def org(cascade: bool = False) -> Any:
    return uid(ForeignKey("organizations.id", ondelete="CASCADE" if cascade else None), nullable=False)


def ref(target: str, null: bool = True, ondelete: str | None = None) -> Any:
    return uid(ForeignKey(f"{target}.id", ondelete=ondelete), nullable=null)


def s(size: int, null: bool = False, default: str | None = None) -> Any:
    return Column(String(size), nullable=null, default=default, server_default=default)


def ts(null: bool = True) -> Any:
    return Column(DateTime(timezone=True), nullable=null)


def now(update: bool = False) -> Any:
    return Column(DateTime(timezone=True), nullable=False, default=utcnow, server_default=text("now()"), onupdate=utcnow if update else None)  # fmt: skip


def flag(default: bool = False) -> Any:
    return Column(Boolean, nullable=False, default=default, server_default=text(str(default).lower()))


def js(empty: str = "{}", null: bool = False) -> Any:
    if null:
        return Column(JSONB(none_as_null=True), nullable=True)
    if empty == "{}":
        return Column(JSONB, nullable=False, default=dict, server_default=text("'{}'::jsonb"))
    return Column(JSONB, nullable=False, default=list, server_default=text("'[]'::jsonb"))


def num(default: int = 0) -> Any:
    return Column(Integer, nullable=False, default=default, server_default=text(str(default)))


def one_of(column: str, *values: str) -> CheckConstraint:
    return CheckConstraint(f"{column} IN ({', '.join(repr(v) for v in values)})", name=f"ck_{column}_values")


SEVERITIES = ("critical", "high", "medium", "low", "info")


# --- 001 identity ---------------------------------------------------------------------------------------------------
class Organization(Base):
    __tablename__ = "organizations"
    id = pk()
    name = s(150)
    slug = col(String(64), nullable=False, unique=True)
    industry_type = s(32)
    plan_tier = s(32, default="sandbox")
    status = s(24, default="active")
    default_timezone = s(64, default="Asia/Kolkata")
    event_retention_days = num(180)
    audit_retention_days = num(365)
    settings_json = js()
    encryption_key_arn = s(2048, True)  # the customer's own KMS key; empty means ours
    created_at = now()
    updated_at = now(True)
    __table_args__ = (
        CheckConstraint("audit_retention_days >= 180", name="ck_audit_retention_floor"),
        CheckConstraint("event_retention_days >= 30", name="ck_event_retention_floor"),
        one_of("status", "active", "suspended", "sandbox", "deleted"),
        Index("ix_org_status_plan", "status", "plan_tier"),
    )


class User(Base):
    __tablename__ = "users"
    id = pk()
    primary_organization_id = ref("organizations")
    email = col(CITEXT, nullable=False, unique=True)
    full_name = s(150)
    password_hash = col(Text, nullable=False)
    mfa_enabled = flag()
    mfa_secret_encrypted = col(LargeBinary)
    mfa_backup_codes_hashes = js(null=True)
    status = s(24, default="pending_verification")
    is_platform_admin = flag()
    token_version = num(1)
    failed_login_count = num(0)
    locked_until = ts()
    last_login_at = ts()
    created_at = now()
    updated_at = now(True)
    __table_args__ = (
        one_of("status", "pending_verification", "invited", "active", "suspended", "deleted"),
        Index("ix_users_org_status", "primary_organization_id", "status"),
    )


class Role(Base):
    __tablename__ = "roles"
    id = pk()
    organization_id = ref("organizations")
    name = s(64)
    display_name = s(100)
    description = col(Text, nullable=False)
    is_system_role = flag()
    created_at = now()
    __table_args__ = (
        Index(
            "uq_roles_scope_name",
            text("COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid)"),
            "name",
            unique=True,
        ),
        Index("ix_roles_org_name", "organization_id", "name"),
    )


class Permission(Base):
    __tablename__ = "permissions"
    id = pk()
    code = col(String(96), nullable=False, unique=True)
    module = s(48)
    description = col(Text, nullable=False)


class RolePermission(Base):
    __tablename__ = "role_permissions"
    role_id = uid(ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True)
    permission_id = uid(ForeignKey("permissions.id", ondelete="CASCADE"), primary_key=True)
    __table_args__ = (Index("ix_role_permissions_perm", "permission_id"),)


class UserRole(Base):
    __tablename__ = "user_roles"
    id = pk()
    organization_id = org(True)
    user_id = ref("users", False, "CASCADE")
    role_id = ref("roles", False, "RESTRICT")
    granted_by = ref("users")
    created_at = now()
    __table_args__ = (
        UniqueConstraint("organization_id", "user_id", "role_id", name="uq_user_roles"),
        Index("ix_user_roles_org_user", "organization_id", "user_id"),
        Index("ix_user_roles_user", "user_id"),
    )


class UserSession(Base):
    __tablename__ = "user_sessions"
    id = pk()
    user_id = ref("users", False, "CASCADE")
    organization_id = ref("organizations")
    token_family_id = uid(nullable=False)
    refresh_token_hash = col(CHAR(64), nullable=False, unique=True)
    ip_address = col(INET, nullable=False)
    user_agent = s(512)
    mfa_verified = flag()
    last_mfa_at = ts()  # when a second step was really checked; a refresh copies it and never renews it
    expires_at = ts(False)
    revoked_at = ts()
    revocation_reason = s(64, True)
    created_at = now()
    __table_args__ = (
        Index("ix_sessions_user", "user_id", "revoked_at"),
        Index("ix_sessions_family", "token_family_id"),
        Index("ix_sessions_expiry", "expires_at"),
    )


class UserToken(Base):
    """Single-use emailed tokens: address verification, password reset and invitations. Only the hash is stored."""

    __tablename__ = "user_tokens"
    id = pk()
    user_id = ref("users", False, "CASCADE")
    organization_id = ref("organizations")
    purpose = s(24)
    token_hash = col(CHAR(64), nullable=False, unique=True)
    payload_json = js()  # invitations: address, name and roles to grant on acceptance
    expires_at = ts(False)
    used_at = ts()
    created_at = now()
    __table_args__ = (
        one_of("purpose", "verify_email", "reset_password", "invite"),
        Index("ix_user_tokens_user", "user_id", "purpose"),
    )


# --- 002 assets, domains, integrations, audit -----------------------------------------------------------------------
class Asset(Base):
    __tablename__ = "assets"
    id = pk()
    organization_id = org()
    parent_asset_id = ref("assets")
    name = s(200)
    asset_type = s(32)
    environment = s(24, default="production")
    criticality = s(16, default="medium")
    exposure = s(24, default="internal")
    owner_team = s(120, True)
    metadata_json = js()
    is_synthetic = flag()
    archived_at = ts()
    created_at = now()
    updated_at = now(True)
    __table_args__ = (
        one_of("criticality", "critical", "high", "medium", "low"),
        one_of("exposure", "internet_facing", "partner_facing", "internal"),
        Index(
            "uq_assets_active",
            "organization_id",
            "asset_type",
            "environment",
            "name",
            unique=True,
            postgresql_where=text("archived_at IS NULL"),
        ),
        Index("ix_assets_org_type", "organization_id", "asset_type", "criticality"),
        Index("ix_assets_parent", "parent_asset_id"),
        Index("ix_assets_meta", "metadata_json", postgresql_using="gin"),
    )


class Domain(Base):
    __tablename__ = "domains"
    id = pk()
    organization_id = org()
    asset_id = ref("assets", False)
    domain_name = s(253)
    verification_method = s(24)
    verification_token = s(128)
    verification_status = s(24, default="pending")
    verified_at = ts()
    monitoring_enabled = flag(True)
    scan_frequency_hours = num(24)
    last_checked_at = ts()
    last_check_error = s(255, True)
    known_issuers = js("[]")  # who normally issues certificates for it
    certificates_checked_at = ts()
    is_synthetic = flag()
    created_at = now()
    __table_args__ = (
        UniqueConstraint("organization_id", "domain_name", name="uq_domains_org_name"),
        one_of("verification_status", "pending", "verified", "failed"),
        Index("ix_domains_org_status", "organization_id", "verification_status"),
        Index("ix_domains_name", "domain_name"),
    )


class Integration(Base):
    __tablename__ = "integrations"
    id = pk()
    organization_id = org()
    kind = s(32)
    provider_name = s(64)
    display_name = s(120)
    config_json = js()
    encrypted_credentials = col(LargeBinary)
    kms_key_id = s(128, True)
    key_prefix = s(24, True)
    key_hash = col(CHAR(64))
    allowed_cidrs = js("[]")  # ingestion keys: where calls may come from; empty means anywhere
    expires_at = ts()
    cert_fingerprint_sha256 = col(CHAR(64))
    require_signature = flag()
    status = s(24, default="active")
    last_health_check_at = ts()
    last_error = col(Text)
    created_at = now()
    updated_at = now(True)
    __table_args__ = (
        Index("uq_integrations_key_hash", "key_hash", unique=True, postgresql_where=text("key_hash IS NOT NULL")),
        Index("ix_integrations_org_kind", "organization_id", "kind", "status"),
    )


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id = col(BigInteger, Identity(always=False), primary_key=True)
    organization_id = uid()
    actor_user_id = uid()
    actor_type = s(24)
    action = s(96)
    resource_type = s(48)
    resource_id = s(128, True)
    ip_address = col(INET)
    correlation_id = uid()
    details_json = js()
    prev_hash = col(CHAR(64), nullable=False)
    entry_hash = col(CHAR(64), nullable=False)
    occurred_at = now()
    __table_args__ = (
        Index("ix_audit_org_time", "organization_id", text("occurred_at DESC")),
        Index("ix_audit_action_time", "action", text("occurred_at DESC")),
        Index("ix_audit_actor_time", "actor_user_id", text("occurred_at DESC")),
    )


class AuditChainHead(Base):
    """Last hash of each audit chain. Holds no tenant data; locking its row serialises appends per chain."""

    __tablename__ = "audit_chain_heads"
    chain_key = uid(primary_key=True)
    last_hash = col(CHAR(64), nullable=False)
    entry_count = col(BigInteger, nullable=False, server_default=text("0"))


# --- 003 events, alerts, scores, notifications ----------------------------------------------------------------------
class SecurityEvent(Base):
    __tablename__ = "security_events"
    id = uid(primary_key=True, default=uuid.uuid4, server_default=text("gen_random_uuid()"))
    occurred_at = col(DateTime(timezone=True), primary_key=True, nullable=False)
    organization_id = uid(nullable=False)
    asset_id = uid()
    source_engine = s(32)
    event_category = s(48)
    event_type = s(64)
    severity = s(16)
    actor_ref = s(128, True)
    source_ip = col(INET)
    geo_country = col(CHAR(2))
    geo_asn = col(Integer)
    device_fingerprint_hash = col(CHAR(64))
    ingested_at = now()
    normalized_attributes = js()
    is_synthetic = flag()
    __table_args__ = (
        one_of("severity", *SEVERITIES),
        Index("ix_events_time_brin", "occurred_at", postgresql_using="brin"),
        Index("ix_events_org_engine_time", "organization_id", "source_engine", text("occurred_at DESC")),
        Index(
            "ix_events_org_actor_time",
            "organization_id",
            "actor_ref",
            text("occurred_at DESC"),
            postgresql_where=text("actor_ref IS NOT NULL"),
        ),
        Index("ix_events_org_ip", "organization_id", "source_ip"),
        Index("ix_events_attrs", "normalized_attributes", postgresql_using="gin"),
        {"postgresql_partition_by": "RANGE (occurred_at)"},
    )


class ThreatAlert(Base):
    __tablename__ = "threat_alerts"
    id = pk()
    organization_id = org()
    asset_id = ref("assets")
    incident_id = uid()  # foreign key added in migration 008, once incidents exist
    source_engine = s(32)
    rule_code = s(64)
    dedup_key = col(CHAR(64), nullable=False)
    entity_ref = s(255, True)
    title = s(255)
    description = col(Text, nullable=False)
    severity = s(16)
    risk_score = col(Numeric(5, 2, asdecimal=False), nullable=False)
    confidence = col(Numeric(4, 3, asdecimal=False), nullable=False)
    status = s(24, default="open")
    occurrence_count = num(1)
    evidence_event_ids = js("[]")
    explanation_json = js()
    first_seen_at = ts(False)
    last_seen_at = ts(False)
    is_synthetic = flag()
    __table_args__ = (
        CheckConstraint("risk_score BETWEEN 0 AND 100", name="ck_alert_score"),
        one_of("severity", *SEVERITIES),
        one_of(
            "status",
            "open",
            "acknowledged",
            "escalated",
            "suppressed",
            "resolved",
            "false_positive",
            "benign_positive",
            "true_positive",
        ),
        Index("ix_alerts_queue", "organization_id", "status", "severity", text("last_seen_at DESC")),
        Index("ix_alerts_recent", "organization_id", text("last_seen_at DESC"), "id"),
        Index("uq_alerts_active_dedup", "organization_id", "dedup_key", unique=True),
        Index("ix_alerts_incident", "incident_id"),
        Index("ix_alerts_entity", "organization_id", "entity_ref"),
    )


class RiskScore(Base):
    __tablename__ = "risk_scores"
    id = pk()
    organization_id = org()
    entity_type = s(32)
    entity_ref = s(128)
    engine_scope = s(32)
    score = col(Numeric(5, 2, asdecimal=False), nullable=False)
    risk_level = s(16)
    contributing_factors = js("[]")
    calculated_at = ts(False)
    __table_args__ = (
        CheckConstraint("score BETWEEN 0 AND 100", name="ck_risk_score"),
        Index("ix_risk_entity", "organization_id", "entity_type", "entity_ref", text("calculated_at DESC")),
    )


class Notification(Base):
    __tablename__ = "notifications"
    id = pk()
    organization_id = org()
    user_id = ref("users", False, "CASCADE")
    source_type = s(32)
    source_id = uid(nullable=False)
    channel = s(24)
    priority = s(16)
    title = s(255)
    body_preview = col(Text, nullable=False)
    deep_link = s(255)
    delivery_status = s(24, default="queued")
    retry_count = col(SmallInteger, nullable=False, default=0, server_default=text("0"))
    next_attempt_at = ts()
    error_code = s(120, True)
    read_at = ts()
    sent_at = ts()
    created_at = now()
    __table_args__ = (
        Index("ix_notifications_inbox", "organization_id", "user_id", "read_at", text("created_at DESC")),
        Index("ix_notifications_delivery", "delivery_status", "created_at"),
    )


class NotificationPreference(Base):
    __tablename__ = "notification_preferences"
    id = pk()
    organization_id = org()
    user_id = ref("users", False, "CASCADE")
    channel = s(24)
    min_severity = s(16, default="high")
    digest_mode = s(24, default="immediate")
    quiet_hours_json = js(null=True)
    enabled = flag(True)
    updated_at = now(True)
    __table_args__ = (UniqueConstraint("organization_id", "user_id", "channel", name="uq_notification_pref"),)


class SuppressionRule(Base):
    __tablename__ = "suppression_rules"
    id = pk()
    organization_id = org()
    rule_code = s(64)
    entity_ref = s(255, True)
    reason = col(Text, nullable=False)
    created_by = ref("users")
    expires_at = ts(False)
    created_at = now()
    __table_args__ = (Index("ix_suppression_lookup", "organization_id", "rule_code", "expires_at"),)


# --- 004 ML ---------------------------------------------------------------------------------------------------------
class ModelVersion(Base):
    __tablename__ = "model_versions"
    id = pk()
    model_name = s(64)
    engine = s(32)
    version = s(32)
    algorithm = s(48)
    artifact_s3_key = s(512)
    artifact_sha256 = col(CHAR(64), nullable=False)
    feature_schema_json = js()
    metrics_json = js()
    training_data_note = col(Text, nullable=False)
    deployment_stage = s(24, default="staged")
    promoted_by = ref("users")
    promoted_at = ts()
    created_at = now()
    __table_args__ = (
        UniqueConstraint("model_name", "version", name="uq_model_version"),
        one_of("deployment_stage", "staged", "shadow", "canary", "production", "retired"),
        Index("ix_model_stage", "engine", "deployment_stage"),
    )


class ModelPrediction(Base):
    __tablename__ = "model_predictions"
    id = pk()
    organization_id = org()
    model_version_id = ref("model_versions", False)
    engine = s(32)
    subject_type = s(32)
    subject_id = uid(nullable=False)
    raw_anomaly_score = col(Numeric(6, 5, asdecimal=False), nullable=False)
    normalized_risk_score = col(Numeric(5, 2, asdecimal=False), nullable=False)
    explanation_json = js()
    inference_ms = num(0)
    analyst_feedback = s(32, True)
    feedback_at = ts()
    created_at = now()
    __table_args__ = (
        Index("ix_predictions_org_engine", "organization_id", "engine", text("created_at DESC")),
        Index("ix_predictions_feedback", "model_version_id", "analyst_feedback"),
        Index("ix_predictions_subject", "subject_id"),
    )


# --- 005 LeakWatch --------------------------------------------------------------------------------------------------
class ExposedAsset(Base):
    __tablename__ = "exposed_assets"
    id = pk()
    organization_id = org()
    domain_id = ref("domains", False)
    asset_id = ref("assets")
    exposed_identifier = s(255)
    identifier_hash = col(CHAR(64), nullable=False)
    breach_name = s(160)
    breach_date = col(Date)
    source_provider = s(64)
    exposed_data_classes = js("[]")
    severity = s(16)
    exposure_score = col(Numeric(5, 2, asdecimal=False), nullable=False, server_default=text("0"))
    remediation_status = s(24, default="open")
    remediation_notes = col(Text)
    detected_at = ts(False)
    resolved_at = ts()
    is_synthetic = flag()
    __table_args__ = (
        UniqueConstraint("organization_id", "domain_id", "identifier_hash", "breach_name", name="uq_exposure"),
        one_of("remediation_status", "open", "notified_user", "password_reset_confirmed", "false_positive"),
        Index("ix_exposures_queue", "organization_id", "remediation_status", "severity"),
        Index("ix_exposures_domain", "domain_id"),
    )


# --- 006 scans and findings -----------------------------------------------------------------------------------------
class ApiEndpoint(Base):
    __tablename__ = "api_endpoints"
    id = pk()
    organization_id = org()
    asset_id = ref("assets", False)
    domain_id = ref("domains")
    method = s(10)
    path_pattern = s(512)
    base_url = s(512)
    auth_scheme = s(48, default="unknown")
    openapi_operation_id = s(128, True)
    is_internet_facing = flag(True)
    last_scanned_at = ts()
    created_at = now()
    __table_args__ = (
        UniqueConstraint("organization_id", "base_url", "method", "path_pattern", name="uq_endpoint"),
        Index("ix_endpoints_asset", "organization_id", "asset_id"),
        Index("ix_endpoints_domain", "domain_id"),
    )


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    id = pk()
    organization_id = org()
    asset_id = ref("assets")
    engine = s(32)
    job_type = s(48)
    target_summary = s(255)
    authorized_by = ref("users")  # NULL for CI/CD keys and scheduled sweeps; the audit record names the caller
    config_json = js()
    status = s(24, default="queued")
    progress = col(SmallInteger, nullable=False, default=0, server_default=text("0"))
    findings_count = num(0)
    artifact_storage_key = s(512, True)
    artifact_sha256 = col(CHAR(64))
    error_summary = col(Text)
    started_at = ts()
    completed_at = ts()
    created_at = now()
    __table_args__ = (
        one_of("status", "queued", "running", "completed", "partial_failed", "failed", "timed_out", "cancelled"),
        Index("ix_scan_jobs_queue", "organization_id", "engine", "status", text("created_at DESC")),
    )


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = pk()
    organization_id = org()
    asset_id = ref("assets", False)
    api_endpoint_id = ref("api_endpoints")
    scan_job_id = ref("scan_jobs", False)
    source_engine = s(32)
    vuln_type = s(32)
    finding_key = col(CHAR(64), nullable=False)
    cve_id = s(32, True)
    owasp_category = s(80, True)
    package_name = s(200, True)
    installed_version = s(64, True)
    fixed_version = s(64, True)
    cvss_score = col(Numeric(3, 1, asdecimal=False))
    is_kev_listed = flag()
    severity = s(16)
    priority_score = col(Numeric(5, 2, asdecimal=False), nullable=False)
    title = s(255)
    remediation_text = col(Text, nullable=False)
    evidence_redacted_json = js()
    status = s(24, default="open")
    first_detected_at = ts(False)
    last_detected_at = ts(False)
    resolved_at = ts()
    is_synthetic = flag()
    __table_args__ = (
        UniqueConstraint("organization_id", "asset_id", "finding_key", name="uq_vulnerability_finding"),
        one_of("severity", *SEVERITIES),
        one_of("status", "open", "in_progress", "resolved", "accepted_risk", "false_positive"),
        Index("ix_vulns_queue", "organization_id", "status", "severity", text("priority_score DESC")),
        Index("ix_vulns_cve", "organization_id", "cve_id"),
        Index("ix_vulns_asset", "asset_id", "status"),
    )


class RemediationTask(Base):
    __tablename__ = "remediation_tasks"
    id = pk()
    organization_id = org()
    asset_id = ref("assets")
    incident_id = uid()  # foreign key added in migration 008
    vulnerability_id = ref("vulnerabilities")
    title = s(255)
    instructions = col(Text, nullable=False)
    priority = s(16)
    status = s(24, default="todo")
    assigned_to = ref("users")
    due_at = ts()
    completed_at = ts()
    created_at = now()
    updated_at = now(True)
    __table_args__ = (
        one_of("priority", "critical", "high", "medium", "low"),
        one_of("status", "todo", "in_progress", "blocked", "done", "cancelled"),
        Index("ix_tasks_queue", "organization_id", "status", "priority", "due_at"),
        Index("ix_tasks_assignee", "assigned_to", "status"),
    )


# --- 007 FraudSense -------------------------------------------------------------------------------------------------
class TransactionMetadata(Base):
    __tablename__ = "transactions_metadata"
    id = pk()
    organization_id = org()
    asset_id = ref("assets")
    external_tx_ref = s(128)
    account_pseudonym = s(128)
    beneficiary_pseudonym = s(128, True)
    amount = col(Numeric(18, 4, asdecimal=False), nullable=False)
    currency = col(CHAR(3), nullable=False)
    channel = s(32)
    merchant_category = s(64, True)
    geo_country = col(CHAR(2))
    beneficiary_age_hours = col(Numeric(10, 2, asdecimal=False))
    occurred_at = ts(False)
    risk_score = col(Numeric(5, 2, asdecimal=False))
    anomaly_status = s(40, default="pending_scoring")
    scoring_mode = s(24, True)
    analyst_disposition = s(32, True)
    features_json = js()
    is_synthetic = flag()
    created_at = now()
    __table_args__ = (
        UniqueConstraint("organization_id", "external_tx_ref", name="uq_transaction_ref"),
        CheckConstraint("amount > 0", name="ck_amount_positive"),
        Index("ix_tx_account_time", "organization_id", "account_pseudonym", text("occurred_at DESC")),
        Index("ix_tx_beneficiary_time", "organization_id", "beneficiary_pseudonym", text("occurred_at DESC")),
        Index("ix_tx_queue", "organization_id", "anomaly_status", text("risk_score DESC")),
    )


# --- 008 incidents --------------------------------------------------------------------------------------------------
class Incident(Base):
    __tablename__ = "incidents"
    id = pk()
    organization_id = org()
    incident_number = s(32)
    title = s(255)
    summary = col(Text, nullable=False)
    ai_investigation_brief = col(Text)
    severity = s(16)
    priority = s(8)
    correlation_confidence = col(Numeric(4, 3, asdecimal=False))
    correlation_rule = s(32, True)
    primary_entity = s(255, True)
    asset_id = ref("assets")
    status = s(24, default="open")
    assigned_to = ref("users")
    created_by = ref("users")
    closing_disposition = s(32, True)
    resolution_summary = col(Text)
    version = num(1)
    escalated_at = ts()
    acknowledged_at = ts()
    contained_at = ts()
    resolved_at = ts()
    closed_at = ts()
    is_synthetic = flag()
    created_at = now()
    updated_at = now(True)
    __table_args__ = (
        UniqueConstraint("organization_id", "incident_number", name="uq_org_incident_number"),
        one_of("severity", "critical", "high", "medium", "low"),
        one_of("priority", "P1", "P2", "P3", "P4"),
        one_of("status", "open", "triaging", "investigating", "contained", "resolved", "closed"),
        CheckConstraint("correlation_confidence BETWEEN 0 AND 1", name="ck_incident_confidence"),
        CheckConstraint(
            "status <> 'closed' OR (closing_disposition IS NOT NULL AND length(resolution_summary) >= 20)",
            name="ck_incident_closure",
        ),
        Index("ix_incidents_queue", "organization_id", "status", "priority", text("created_at DESC")),
        Index("ix_incidents_assignee", "organization_id", "assigned_to", "status"),
    )


class IncidentEvidence(Base):
    __tablename__ = "incident_evidence"
    id = pk()
    organization_id = org()
    incident_id = ref("incidents", False, "CASCADE")
    evidence_type = s(32)
    title = s(200)
    description = col(Text)
    storage_object_key = s(512, True)
    sha256_digest = col(CHAR(64))
    metadata_json = js()
    added_by = ref("users")  # NULL when the correlation engine snapshots evidence itself
    created_at = now()
    __table_args__ = (Index("ix_evidence_incident", "organization_id", "incident_id", "created_at"),)


class ReportSchedule(Base):
    __tablename__ = "report_schedules"
    id = pk()
    organization_id = org()
    report_type = s(48)
    format = s(8)
    cadence = s(16)
    created_by = ref("users", False)
    enabled = flag(True)
    next_run_at = ts(False)
    last_run_at = ts()
    created_at = now()
    __table_args__ = (one_of("cadence", "weekly", "monthly"),)


# --- 009 shared catalogues (no tenant data) -------------------------------------------------------------------------
class KevEntry(Base):
    __tablename__ = "kev_catalog"
    cve_id = col(String(32), primary_key=True)
    vendor = s(200)
    product = s(200)
    name = s(300)
    date_added = col(Date)
    due_date = col(Date)
    known_ransomware = flag()


class VulnAdvisory(Base):
    __tablename__ = "vuln_advisories"
    id = col(String(64), primary_key=True)
    cve_id = col(String(32), index=True)
    cvss_score = col(Numeric(3, 1, asdecimal=False))
    cvss_vector = s(120, True)
    summary = col(Text, nullable=False)
    source = s(16)
    details_json = js()
    fetched_at = now()


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    ioc_type = col(String(16), primary_key=True)
    value = col(String(255), primary_key=True)
    source = col(String(48), primary_key=True)
    reputation_score = num(0)
    tags = js("[]")
    is_synthetic = flag()
    updated_at = now(True)


class FeedStatus(Base):
    __tablename__ = "feed_status"
    feed = col(String(32), primary_key=True)
    last_success_at = ts()
    last_attempt_at = ts()
    record_count = num(0)
    last_error = col(Text)


class DemoInquiry(Base):
    __tablename__ = "demo_inquiries"
    id = pk()
    full_name = s(150)
    work_email = s(254)
    organization_name = s(200)
    industry_vertical = s(32)
    estimated_assets = s(32, True)
    created_at = now()


# --- 010 enterprise extensions --------------------------------------------------------------------------------------
class SsoConnection(Base):
    __tablename__ = "sso_connections"
    id = pk()
    organization_id = org()
    protocol = s(8)
    display_name = s(120)
    config_json = js()
    encrypted_credentials = col(LargeBinary)
    email_domain = s(253)
    default_role = s(64, default="security_analyst")
    enabled = flag(True)
    created_at = now()
    __table_args__ = (
        one_of("protocol", "oidc", "saml"),
        UniqueConstraint("organization_id", "email_domain", name="uq_sso_domain"),
    )


class WebauthnCredential(Base):
    __tablename__ = "webauthn_credentials"
    id = pk()
    user_id = ref("users", False, "CASCADE")
    credential_id = col(LargeBinary, nullable=False, unique=True)
    public_key = col(LargeBinary, nullable=False)
    sign_count = col(BigInteger, nullable=False, server_default=text("0"))
    label = s(80)
    last_used_at = ts()
    created_at = now()


class SoarAction(Base):
    __tablename__ = "soar_actions"
    id = pk()
    organization_id = org()
    incident_id = ref("incidents", False)
    integration_id = ref("integrations")
    playbook = s(48)
    target_ref = s(255)
    justification = col(Text, nullable=False)
    status = s(24, default="pending_approval")
    requested_by = ref("users", False)
    decided_by = ref("users")
    decided_at = ts()
    executed_at = ts()
    result_json = js()
    expires_at = ts(False)
    created_at = now()
    __table_args__ = (
        one_of("status", "pending_approval", "approved", "rejected", "executed", "failed", "expired"),
        Index("ix_soar_queue", "organization_id", "status", text("created_at DESC")),
    )


class ScanAgent(Base):
    __tablename__ = "scan_agents"
    id = pk()
    organization_id = org()
    name = s(120)
    key_prefix = s(24)
    key_hash = col(CHAR(64), nullable=False, unique=True)
    cert_fingerprint_sha256 = col(CHAR(64))
    allowed_networks = js("[]")
    allowed_hosts = js("[]")
    approved_by = ref("users", False)
    scope_expires_at = ts(False)
    encrypted_signing_secret = col(LargeBinary)  # set: every call of this agent must be signed
    status = s(24, default="active")
    last_seen_at = ts()
    created_at = now()


# --- 012 banking defense --------------------------------------------------------------------------------------------
class VendorPartner(Base):
    __tablename__ = "vendor_partners"
    id = pk()
    organization_id = org()
    name = s(150)
    slug = s(64)
    risk_tier = s(16, default="medium")
    linked_key_id = ref("integrations")
    linked_asset_ids = js("[]")
    linked_endpoint_ids = js("[]")
    hourly_payout_cap = col(Numeric(18, 2, asdecimal=False))
    hourly_api_cap = col(Integer)
    active_from_hour = col(SmallInteger)  # in the organisation's time zone; both empty means around the clock
    active_to_hour = col(SmallInteger)
    sla_attested_at = col(Date)
    vapt_valid_until = col(Date)
    status = s(16, default="active")
    limited_until = ts()  # payments are held for review until then
    limit_reason = s(255, True)
    suspended_at = ts()
    created_by = ref("users")
    created_at = now()
    updated_at = now(True)


class WorkflowAuditEvent(Base):
    __tablename__ = "workflow_audit_events"
    id = pk()
    organization_id = org()
    tx_ref = s(128)
    step_type = s(32)
    actor_ref = s(128)
    account_ref = s(128, True)
    device_fingerprint_hash = col(CHAR(64))
    source_ip = col(INET)
    amount = col(Numeric(18, 2, asdecimal=False))
    currency = col(CHAR(3))
    item_count = col(Integer)
    findings = js("[]")
    occurred_at = ts(False)
    is_synthetic = flag()
    created_at = now()


class BeneficiaryCooldown(Base):
    __tablename__ = "beneficiary_cooldowns"
    id = pk()
    organization_id = org()
    account_ref = s(128, default="*")  # "*" means every account
    beneficiary_ref = s(128)
    is_blocked = flag(True)
    cooldown_until = ts()
    reason = s(500)
    created_by = ref("users")
    created_at = now()


class PaymentDecision(Base):
    __tablename__ = "payment_decisions"
    id = pk()
    organization_id = org()
    external_tx_ref = s(128)
    account_pseudonym = s(128)
    beneficiary_pseudonym = s(128, True)
    amount = col(Numeric(18, 4, asdecimal=False), nullable=False)
    currency = col(CHAR(3), nullable=False)
    channel = s(32)
    vendor_id = ref("vendor_partners")
    decision = s(20)
    risk_score = col(Numeric(5, 2, asdecimal=False))
    reasons = js("[]")
    degraded = flag()
    latency_ms = col(Numeric(8, 2, asdecimal=False))
    resolution = s(16, True)
    resolved_by = ref("users")
    resolved_at = ts()
    resolution_note = s(2000, True)
    is_synthetic = flag()
    decided_at = ts(False)



# --- 013 fusion -----------------------------------------------------------------------------------------------------
class MuleCluster(Base):
    __tablename__ = "mule_clusters"
    id = pk()
    organization_id = org()
    cluster_hash = col(CHAR(64), nullable=False)
    hops = col(SmallInteger, nullable=False)
    node_refs = js("[]")
    edges = js("[]")
    shared_signals = js("[]")
    total_amount = col(Numeric(18, 2, asdecimal=False), nullable=False)
    risk_score = col(Numeric(5, 2, asdecimal=False), nullable=False)
    status = s(24, default="open")
    status_note = s(2000, True)
    decided_by = ref("users")
    export_status = s(16, default="none")
    first_seen_at = ts(False)
    last_seen_at = ts(False)
    is_synthetic = flag()
    created_at = now()


class DiscoveredShadowApi(Base):
    __tablename__ = "discovered_shadow_apis"
    id = pk()
    organization_id = org()
    host = s(253, default="")
    method = s(10)
    normalized_path = s(512)
    kind = s(16, default="undocumented")
    status = s(16, default="new")
    sample_status_codes = js("[]")
    hit_count = col(BigInteger, nullable=False, server_default=text("0"))
    bola_suspect_count = num(0)
    first_seen_at = ts(False)
    last_seen_at = ts(False)


class LookalikeDomain(Base):
    __tablename__ = "lookalike_domains"
    id = pk()
    organization_id = org()
    source_domain_id = ref("domains", False, "CASCADE")
    lookalike_domain = s(253)
    reason = s(255)
    score = col(SmallInteger, nullable=False)
    issuer_ca = s(255, True)
    certificate_from = ts()
    detected_at = now()
    takedown_status = s(16, default="new")
    note = s(1000, True)
    is_synthetic = flag()


class OrgThreatIndicator(Base):
    """Indicators from an organisation's own feeds. `threat_indicators` above is shared and only ever holds public data."""

    __tablename__ = "org_threat_indicators"
    organization_id = uid(ForeignKey("organizations.id"), primary_key=True)
    ioc_type = col(String(16), primary_key=True)
    value = col(String(255), primary_key=True)
    source = col(String(80), primary_key=True)
    reputation_score = col(SmallInteger, nullable=False)
    tags = js("[]")
    valid_until = ts()
    updated_at = now(True)



# --- 014 resilience -------------------------------------------------------------------------------------------------
class CanaryTrap(Base):
    __tablename__ = "canary_traps"
    id = pk()
    organization_id = org()
    trap_type = s(16)
    label = s(120)
    placed_at = s(255)
    trap_token_hash = col(CHAR(64), nullable=False, unique=True)
    hint = s(40)
    trigger_count = num(0)
    last_triggered_at = ts()
    last_source_ip = col(INET)
    active = flag(True)
    created_by = ref("users")
    created_at = now()


MIGRATION_TABLES: dict[str, list[type[Base]]] = {
    "001": [Organization, User, Role, Permission, RolePermission, UserRole, UserSession, UserToken],
    "002": [Asset, Domain, Integration, AuditLog, AuditChainHead],
    "003": [SecurityEvent, ThreatAlert, RiskScore, Notification, NotificationPreference, SuppressionRule],
    "004": [ModelVersion, ModelPrediction],
    "005": [ExposedAsset],
    "006": [ApiEndpoint, ScanJob, Vulnerability, RemediationTask],
    "007": [TransactionMetadata],
    "008": [Incident, IncidentEvidence, ReportSchedule],
    "009": [KevEntry, VulnAdvisory, ThreatIndicator, FeedStatus, DemoInquiry],
    "010": [SsoConnection, WebauthnCredential, SoarAction, ScanAgent],
    "014": [CanaryTrap],
    "013": [MuleCluster, DiscoveredShadowApi, LookalikeDomain, OrgThreatIndicator],
    "012": [VendorPartner, WorkflowAuditEvent, BeneficiaryCooldown, PaymentDecision],
}
