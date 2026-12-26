"""enterprise extensions

Revision ID: 010
"""

from alembic import op

from migration_helpers import enable_tenant_rls, run

revision = "010"
down_revision = "009"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE sso_connections (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    protocol VARCHAR(8) NOT NULL, 
    display_name VARCHAR(120) NOT NULL, 
    config_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    encrypted_credentials BYTEA, 
    email_domain VARCHAR(253) NOT NULL, 
    default_role VARCHAR(64) DEFAULT 'security_analyst' NOT NULL, 
    enabled BOOLEAN DEFAULT true NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_protocol_values CHECK (protocol IN ('oidc', 'saml')), 
    CONSTRAINT uq_sso_domain UNIQUE (organization_id, email_domain), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id)
)
    """,
    """
CREATE TABLE webauthn_credentials (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    user_id UUID NOT NULL, 
    credential_id BYTEA NOT NULL, 
    public_key BYTEA NOT NULL, 
    sign_count BIGINT DEFAULT 0 NOT NULL, 
    label VARCHAR(80) NOT NULL, 
    last_used_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE, 
    UNIQUE (credential_id)
)
    """,
    """
CREATE TABLE soar_actions (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    incident_id UUID NOT NULL, 
    integration_id UUID, 
    playbook VARCHAR(48) NOT NULL, 
    target_ref VARCHAR(255) NOT NULL, 
    justification TEXT NOT NULL, 
    status VARCHAR(24) DEFAULT 'pending_approval' NOT NULL, 
    requested_by UUID NOT NULL, 
    decided_by UUID, 
    decided_at TIMESTAMP WITH TIME ZONE, 
    executed_at TIMESTAMP WITH TIME ZONE, 
    result_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_status_values CHECK (status IN ('pending_approval', 'approved', 'rejected', 'executed', 'failed', 'expired')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(incident_id) REFERENCES incidents (id), 
    FOREIGN KEY(integration_id) REFERENCES integrations (id), 
    FOREIGN KEY(requested_by) REFERENCES users (id), 
    FOREIGN KEY(decided_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_soar_queue ON soar_actions (organization_id, status, created_at DESC)
    """,
    """
CREATE TABLE scan_agents (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    name VARCHAR(120) NOT NULL, 
    key_prefix VARCHAR(24) NOT NULL, 
    key_hash CHAR(64) NOT NULL, 
    cert_fingerprint_sha256 CHAR(64), 
    allowed_networks JSONB DEFAULT '[]'::jsonb NOT NULL, 
    allowed_hosts JSONB DEFAULT '[]'::jsonb NOT NULL, 
    approved_by UUID NOT NULL, 
    scope_expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    status VARCHAR(24) DEFAULT 'active' NOT NULL, 
    last_seen_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    UNIQUE (key_hash), 
    FOREIGN KEY(approved_by) REFERENCES users (id)
)
    """,
]

TENANT_TABLES = ["soar_actions"]
GRANTED = ["sso_connections", "webauthn_credentials", "soar_actions", "scan_agents"]

BEFORE = r"""

"""

AFTER = r"""
ALTER TABLE sso_connections ENABLE ROW LEVEL SECURITY; ALTER TABLE sso_connections FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_all ON sso_connections FOR ALL USING (organization_id = app_current_org_id() OR id::text = app_lookup_hash() OR email_domain = app_lookup_email()) WITH CHECK (organization_id = app_current_org_id());
ALTER TABLE webauthn_credentials ENABLE ROW LEVEL SECURITY; ALTER TABLE webauthn_credentials FORCE ROW LEVEL SECURITY;
CREATE POLICY webauthn_all ON webauthn_credentials FOR ALL USING (user_id = app_current_user_id()) WITH CHECK (user_id = app_current_user_id());
ALTER TABLE scan_agents ENABLE ROW LEVEL SECURITY; ALTER TABLE scan_agents FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_all ON scan_agents FOR ALL USING (organization_id = app_current_org_id() OR key_hash = app_lookup_hash()) WITH CHECK (organization_id = app_current_org_id() OR key_hash = app_lookup_hash());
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


def downgrade() -> None:
    run(DOWN)
    for table in ["scan_agents", "soar_actions", "webauthn_credentials", "sso_connections"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
