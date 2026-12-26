"""identity tenancy rbac

Revision ID: 001
"""

from alembic import op

from migration_helpers import enable_tenant_rls, run, seed_rbac

revision = "001"
down_revision = None
branch_labels = None
depends_on = None

PERMISSIONS = {
    "org:read": "View organisation profile and settings",
    "org:update": "Change organisation settings and ingestion keys",
    "members:read": "View the member directory",
    "members:write": "Invite, change and remove members",
    "assets:read": "View assets and attack surface",
    "assets:tag": "Change asset tags",
    "assets:write": "Create, edit and archive assets",
    "domains:manage": "Register and verify domains",
    "bankshield:read": "View BankShield activity",
    "bankshield:ingest": "Send authentication telemetry",
    "alerts:triage": "Acknowledge, suppress and escalate alerts",
    "leakwatch:read": "View breach exposures",
    "leakwatch:manage": "Change monitoring and remediation status",
    "api_guardian:read": "View API inventory and findings",
    "api_guardian:write": "Import and register endpoints",
    "api_guardian:scan": "Launch authorised API scans",
    "fraudsense:read": "View transaction anomalies",
    "fraudsense:ingest": "Send transaction metadata",
    "fraudsense:review": "Record fraud review decisions",
    "auditor:read": "View audit findings",
    "auditor:scan": "Launch audit jobs",
    "intelligence:read": "View the intelligence hub",
    "intelligence:correlate": "Run correlation sweeps",
    "incidents:read": "View incidents",
    "incidents:write": "Create, update and add evidence to incidents",
    "incidents:assign": "Assign incidents",
    "incidents:close": "Close incidents",
    "soar:request": "Request a containment action",
    "soar:approve": "Approve a containment action",
    "reports:read": "View and download reports",
    "reports:write": "Generate and schedule reports",
    "integrations:read": "View integration status",
    "integrations:write": "Configure integrations",
    "notifications:policy": "Change tenant escalation policy",
    "audit:read": "View the audit log",
    "platform:admin": "Operate the platform console",
}

ROLES = {
    "org_owner": (
        "Organisation Owner",
        "Full control of the organisation.",
        [
            "alerts:triage",
            "api_guardian:read",
            "api_guardian:scan",
            "api_guardian:write",
            "assets:read",
            "assets:tag",
            "assets:write",
            "audit:read",
            "auditor:read",
            "auditor:scan",
            "bankshield:ingest",
            "bankshield:read",
            "domains:manage",
            "fraudsense:ingest",
            "fraudsense:read",
            "fraudsense:review",
            "incidents:assign",
            "incidents:close",
            "incidents:read",
            "incidents:write",
            "integrations:read",
            "integrations:write",
            "intelligence:correlate",
            "intelligence:read",
            "leakwatch:manage",
            "leakwatch:read",
            "members:read",
            "members:write",
            "notifications:policy",
            "org:read",
            "org:update",
            "reports:read",
            "reports:write",
            "soar:approve",
            "soar:request",
        ],
    ),
    "org_admin": (
        "Organisation Admin",
        "Manages people, settings and integrations.",
        [
            "api_guardian:read",
            "api_guardian:scan",
            "api_guardian:write",
            "assets:read",
            "assets:tag",
            "assets:write",
            "auditor:read",
            "auditor:scan",
            "domains:manage",
            "incidents:read",
            "integrations:read",
            "integrations:write",
            "intelligence:read",
            "leakwatch:manage",
            "leakwatch:read",
            "members:read",
            "members:write",
            "notifications:policy",
            "org:read",
            "org:update",
            "reports:read",
            "reports:write",
        ],
    ),
    "security_lead": (
        "Security Lead",
        "Runs detection and incident response.",
        [
            "alerts:triage",
            "api_guardian:read",
            "api_guardian:scan",
            "api_guardian:write",
            "assets:read",
            "assets:tag",
            "assets:write",
            "auditor:read",
            "auditor:scan",
            "bankshield:read",
            "domains:manage",
            "fraudsense:read",
            "fraudsense:review",
            "incidents:assign",
            "incidents:close",
            "incidents:read",
            "incidents:write",
            "integrations:read",
            "integrations:write",
            "intelligence:correlate",
            "intelligence:read",
            "leakwatch:manage",
            "leakwatch:read",
            "members:read",
            "notifications:policy",
            "org:read",
            "reports:read",
            "reports:write",
            "soar:approve",
            "soar:request",
        ],
    ),
    "security_analyst": (
        "Security Analyst",
        "Triages alerts and investigates.",
        [
            "alerts:triage",
            "api_guardian:read",
            "api_guardian:scan",
            "api_guardian:write",
            "assets:read",
            "assets:tag",
            "auditor:read",
            "auditor:scan",
            "bankshield:read",
            "fraudsense:read",
            "fraudsense:review",
            "incidents:read",
            "incidents:write",
            "intelligence:correlate",
            "intelligence:read",
            "leakwatch:manage",
            "leakwatch:read",
            "org:read",
            "reports:read",
            "soar:request",
        ],
    ),
    "fraud_analyst": (
        "Fraud Analyst",
        "Reviews transaction anomalies.",
        [
            "alerts:triage",
            "assets:read",
            "fraudsense:read",
            "fraudsense:review",
            "incidents:read",
            "incidents:write",
            "intelligence:read",
            "org:read",
            "reports:read",
        ],
    ),
    "auditor_readonly": (
        "Compliance Auditor",
        "Read-only access and audit exports.",
        [
            "api_guardian:read",
            "assets:read",
            "audit:read",
            "auditor:read",
            "bankshield:read",
            "fraudsense:read",
            "incidents:read",
            "integrations:read",
            "intelligence:read",
            "leakwatch:read",
            "members:read",
            "org:read",
            "reports:read",
            "reports:write",
        ],
    ),
    "platform_super_admin": ("Platform Super Admin", "Operates the SaaS platform. No tenant data.", ["platform:admin"]),
}

TABLES = [
    """
CREATE TABLE organizations (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    name VARCHAR(150) NOT NULL, 
    slug VARCHAR(64) NOT NULL, 
    industry_type VARCHAR(32) NOT NULL, 
    plan_tier VARCHAR(32) DEFAULT 'sandbox' NOT NULL, 
    status VARCHAR(24) DEFAULT 'active' NOT NULL, 
    default_timezone VARCHAR(64) DEFAULT 'Asia/Kolkata' NOT NULL, 
    event_retention_days INTEGER DEFAULT 180 NOT NULL, 
    audit_retention_days INTEGER DEFAULT 365 NOT NULL, 
    settings_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_audit_retention_floor CHECK (audit_retention_days >= 180), 
    CONSTRAINT ck_event_retention_floor CHECK (event_retention_days >= 30), 
    CONSTRAINT ck_status_values CHECK (status IN ('active', 'suspended', 'sandbox', 'deleted')), 
    UNIQUE (slug)
)
    """,
    """
CREATE INDEX ix_org_status_plan ON organizations (status, plan_tier)
    """,
    """
CREATE TABLE users (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    primary_organization_id UUID, 
    email CITEXT NOT NULL, 
    full_name VARCHAR(150) NOT NULL, 
    password_hash TEXT NOT NULL, 
    mfa_enabled BOOLEAN DEFAULT false NOT NULL, 
    mfa_secret_encrypted BYTEA, 
    mfa_backup_codes_hashes JSONB, 
    status VARCHAR(24) DEFAULT 'pending_verification' NOT NULL, 
    is_platform_admin BOOLEAN DEFAULT false NOT NULL, 
    token_version INTEGER DEFAULT 1 NOT NULL, 
    failed_login_count INTEGER DEFAULT 0 NOT NULL, 
    locked_until TIMESTAMP WITH TIME ZONE, 
    last_login_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_status_values CHECK (status IN ('pending_verification', 'invited', 'active', 'suspended', 'deleted')), 
    FOREIGN KEY(primary_organization_id) REFERENCES organizations (id), 
    UNIQUE (email)
)
    """,
    """
CREATE INDEX ix_users_org_status ON users (primary_organization_id, status)
    """,
    """
CREATE TABLE roles (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID, 
    name VARCHAR(64) NOT NULL, 
    display_name VARCHAR(100) NOT NULL, 
    description TEXT NOT NULL, 
    is_system_role BOOLEAN DEFAULT false NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id)
)
    """,
    """
CREATE INDEX ix_roles_org_name ON roles (organization_id, name)
    """,
    """
CREATE UNIQUE INDEX uq_roles_scope_name ON roles (COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid), name)
    """,
    """
CREATE TABLE permissions (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    code VARCHAR(96) NOT NULL, 
    module VARCHAR(48) NOT NULL, 
    description TEXT NOT NULL, 
    PRIMARY KEY (id), 
    UNIQUE (code)
)
    """,
    """
CREATE TABLE role_permissions (
    role_id UUID NOT NULL, 
    permission_id UUID NOT NULL, 
    PRIMARY KEY (role_id, permission_id), 
    FOREIGN KEY(role_id) REFERENCES roles (id) ON DELETE CASCADE, 
    FOREIGN KEY(permission_id) REFERENCES permissions (id) ON DELETE CASCADE
)
    """,
    """
CREATE INDEX ix_role_permissions_perm ON role_permissions (permission_id)
    """,
    """
CREATE TABLE user_roles (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    user_id UUID NOT NULL, 
    role_id UUID NOT NULL, 
    granted_by UUID, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_user_roles UNIQUE (organization_id, user_id, role_id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id) ON DELETE CASCADE, 
    FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE, 
    FOREIGN KEY(role_id) REFERENCES roles (id) ON DELETE RESTRICT, 
    FOREIGN KEY(granted_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_user_roles_org_user ON user_roles (organization_id, user_id)
    """,
    """
CREATE INDEX ix_user_roles_user ON user_roles (user_id)
    """,
    """
CREATE TABLE user_sessions (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    user_id UUID NOT NULL, 
    organization_id UUID, 
    token_family_id UUID NOT NULL, 
    refresh_token_hash CHAR(64) NOT NULL, 
    ip_address INET NOT NULL, 
    user_agent VARCHAR(512) NOT NULL, 
    mfa_verified BOOLEAN DEFAULT false NOT NULL, 
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    revoked_at TIMESTAMP WITH TIME ZONE, 
    revocation_reason VARCHAR(64), 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE, 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    UNIQUE (refresh_token_hash)
)
    """,
    """
CREATE INDEX ix_sessions_expiry ON user_sessions (expires_at)
    """,
    """
CREATE INDEX ix_sessions_family ON user_sessions (token_family_id)
    """,
    """
CREATE INDEX ix_sessions_user ON user_sessions (user_id, revoked_at)
    """,
    """
CREATE TABLE user_tokens (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    user_id UUID NOT NULL, 
    organization_id UUID, 
    purpose VARCHAR(24) NOT NULL, 
    token_hash CHAR(64) NOT NULL, 
    payload_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    used_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_purpose_values CHECK (purpose IN ('verify_email', 'reset_password', 'invite')), 
    FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE, 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    UNIQUE (token_hash)
)
    """,
    """
CREATE INDEX ix_user_tokens_user ON user_tokens (user_id, purpose)
    """,
]

TENANT_TABLES = []
GRANTED = ["organizations", "users", "roles", "user_roles", "user_sessions", "user_tokens"]

BEFORE = r"""
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE EXTENSION IF NOT EXISTS citext;
-- Transaction-local context. Each returns NULL/false when unset, so a missing context shows no rows.
CREATE FUNCTION app_current_org_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('app.current_organization_id', true), '')::uuid $$;
CREATE FUNCTION app_current_user_id() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('app.current_user_id', true), '')::uuid $$;
CREATE FUNCTION app_lookup_hash() RETURNS text LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('app.lookup_hash', true), '') $$;
CREATE FUNCTION app_lookup_email() RETURNS citext LANGUAGE sql STABLE AS $$ SELECT NULLIF(current_setting('app.lookup_email', true), '')::citext $$;
CREATE FUNCTION app_platform_scope() RETURNS boolean LANGUAGE sql STABLE AS $$ SELECT COALESCE(current_setting('app.platform_scope', true), '') = 'on' $$;
"""

AFTER = r"""
-- user_roles is the root of membership and must not reference users or organizations (policy recursion).
ALTER TABLE user_roles ENABLE ROW LEVEL SECURITY; ALTER TABLE user_roles FORCE ROW LEVEL SECURITY;
CREATE POLICY membership_read ON user_roles FOR SELECT USING (organization_id = app_current_org_id() OR user_id = app_current_user_id());
CREATE POLICY membership_insert ON user_roles FOR INSERT WITH CHECK (organization_id = app_current_org_id());
CREATE POLICY membership_update ON user_roles FOR UPDATE USING (organization_id = app_current_org_id()) WITH CHECK (organization_id = app_current_org_id());
CREATE POLICY membership_delete ON user_roles FOR DELETE USING (organization_id = app_current_org_id());
ALTER TABLE organizations ENABLE ROW LEVEL SECURITY; ALTER TABLE organizations FORCE ROW LEVEL SECURITY;
CREATE POLICY org_read ON organizations FOR SELECT USING (id = app_current_org_id() OR app_platform_scope() OR EXISTS (SELECT 1 FROM user_roles ur WHERE ur.organization_id = organizations.id AND ur.user_id = app_current_user_id()));
CREATE POLICY org_insert ON organizations FOR INSERT WITH CHECK (id = app_current_org_id());
CREATE POLICY org_update ON organizations FOR UPDATE USING (id = app_current_org_id() OR app_platform_scope()) WITH CHECK (id = app_current_org_id() OR app_platform_scope());
ALTER TABLE users ENABLE ROW LEVEL SECURITY; ALTER TABLE users FORCE ROW LEVEL SECURITY;
CREATE POLICY user_read ON users FOR SELECT USING (id = app_current_user_id() OR email = app_lookup_email() OR EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = users.id AND ur.organization_id = app_current_org_id()));
CREATE POLICY user_insert ON users FOR INSERT WITH CHECK (email = app_lookup_email());
CREATE POLICY user_update ON users FOR UPDATE USING (id = app_current_user_id() OR email = app_lookup_email() OR EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_id = users.id AND ur.organization_id = app_current_org_id())) WITH CHECK (true);
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY; ALTER TABLE user_sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY session_all ON user_sessions FOR ALL USING (user_id = app_current_user_id() OR refresh_token_hash = app_lookup_hash() OR organization_id = app_current_org_id()) WITH CHECK (user_id = app_current_user_id() OR organization_id = app_current_org_id());
ALTER TABLE user_tokens ENABLE ROW LEVEL SECURITY; ALTER TABLE user_tokens FORCE ROW LEVEL SECURITY;
CREATE POLICY token_all ON user_tokens FOR ALL USING (user_id = app_current_user_id() OR token_hash = app_lookup_hash() OR organization_id = app_current_org_id()) WITH CHECK (user_id = app_current_user_id() OR organization_id = app_current_org_id());
ALTER TABLE roles ENABLE ROW LEVEL SECURITY; ALTER TABLE roles FORCE ROW LEVEL SECURITY;
CREATE POLICY role_read ON roles FOR SELECT USING (organization_id IS NULL OR organization_id = app_current_org_id());
CREATE POLICY role_insert ON roles FOR INSERT WITH CHECK (organization_id = app_current_org_id());
CREATE POLICY role_update ON roles FOR UPDATE USING (organization_id = app_current_org_id()) WITH CHECK (organization_id = app_current_org_id());
CREATE POLICY role_delete ON roles FOR DELETE USING (organization_id = app_current_org_id());
GRANT SELECT ON permissions, role_permissions TO cybershield_app;
GRANT INSERT, DELETE ON role_permissions TO cybershield_app;
ALTER TABLE role_permissions ENABLE ROW LEVEL SECURITY; ALTER TABLE role_permissions FORCE ROW LEVEL SECURITY;
CREATE POLICY rp_read ON role_permissions FOR SELECT USING (EXISTS (SELECT 1 FROM roles r WHERE r.id = role_id));
CREATE POLICY rp_insert ON role_permissions FOR INSERT WITH CHECK (EXISTS (SELECT 1 FROM roles r WHERE r.id = role_id AND r.organization_id = app_current_org_id()));
CREATE POLICY rp_delete ON role_permissions FOR DELETE USING (EXISTS (SELECT 1 FROM roles r WHERE r.id = role_id AND r.organization_id = app_current_org_id()));
REVOKE DELETE ON organizations, users FROM cybershield_app;
-- The migrator owns these tables and FORCE applies to it too: let it maintain the system role catalogue.
CREATE POLICY migrator_roles ON roles TO cybershield_migrator USING (true) WITH CHECK (true);
CREATE POLICY migrator_rp ON role_permissions TO cybershield_migrator USING (true) WITH CHECK (true);
"""

DOWN = r"""

"""


def upgrade() -> None:
    run(BEFORE)
    for statement in TABLES:
        op.execute(statement)
    enable_tenant_rls(TENANT_TABLES)
    for table in GRANTED:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO cybershield_app")
    run(AFTER)
    seed_rbac(PERMISSIONS, ROLES)


def downgrade() -> None:
    run(DOWN)
    for table in [
        "user_tokens",
        "user_sessions",
        "user_roles",
        "role_permissions",
        "permissions",
        "roles",
        "users",
        "organizations",
    ]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    op.execute(
        "DROP FUNCTION IF EXISTS app_current_org_id(), app_current_user_id(), app_lookup_hash(), app_lookup_email(), app_platform_scope()"
    )
