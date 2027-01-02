"""banking defense: payment decisions, beneficiary rules, corporate approvals, vendors

Revision ID: 012
"""

from migration_helpers import enable_tenant_rls, run

from alembic import op

revision = "012"
down_revision = "011"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE vendor_partners (
    id UUID DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    name VARCHAR(150) NOT NULL,
    slug VARCHAR(64) NOT NULL,
    risk_tier VARCHAR(16) DEFAULT 'medium' NOT NULL,
    linked_key_id UUID REFERENCES integrations (id),
    linked_asset_ids JSONB DEFAULT '[]'::jsonb NOT NULL,
    linked_endpoint_ids JSONB DEFAULT '[]'::jsonb NOT NULL,
    hourly_payout_cap NUMERIC(18, 2),
    hourly_api_cap INTEGER,
    active_from_hour SMALLINT,
    active_to_hour SMALLINT,
    sla_attested_at DATE,
    vapt_valid_until DATE,
    status VARCHAR(16) DEFAULT 'active' NOT NULL,
    limited_until TIMESTAMP WITH TIME ZONE,
    limit_reason VARCHAR(255),
    suspended_at TIMESTAMP WITH TIME ZONE,
    created_by UUID REFERENCES users (id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    CONSTRAINT uq_vendor_slug UNIQUE (organization_id, slug),
    CONSTRAINT ck_vendor_tier CHECK (risk_tier IN ('critical', 'high', 'medium', 'low')),
    CONSTRAINT ck_vendor_status CHECK (status IN ('active', 'suspended')),
    CONSTRAINT ck_vendor_hours CHECK (active_from_hour BETWEEN 0 AND 23 AND active_to_hour BETWEEN 0 AND 23)
)
    """,
    "CREATE UNIQUE INDEX uq_vendor_key ON vendor_partners (linked_key_id) WHERE linked_key_id IS NOT NULL",
    """
CREATE TABLE workflow_audit_events (
    id UUID NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    tx_ref VARCHAR(128) NOT NULL,
    step_type VARCHAR(32) NOT NULL,
    actor_ref VARCHAR(128) NOT NULL,
    account_ref VARCHAR(128),
    device_fingerprint_hash CHAR(64),
    source_ip INET,
    amount NUMERIC(18, 2),
    currency CHAR(3),
    item_count INTEGER,
    findings JSONB DEFAULT '[]'::jsonb NOT NULL,
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL,
    is_synthetic BOOLEAN DEFAULT false NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    CONSTRAINT ck_workflow_step CHECK (step_type IN ('maker_created', 'checker_approved', 'otp_challenge_passed', 'otp_challenge_bypassed', 'beneficiary_bulk_added', 'limit_modified'))
)
    """,
    "CREATE INDEX ix_workflow_tx ON workflow_audit_events (organization_id, tx_ref, occurred_at)",
    "CREATE INDEX ix_workflow_account ON workflow_audit_events (organization_id, account_ref, occurred_at DESC)",
    "CREATE INDEX ix_workflow_time ON workflow_audit_events (organization_id, occurred_at DESC)",
    """
CREATE TABLE beneficiary_cooldowns (
    id UUID DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    account_ref VARCHAR(128) DEFAULT '*' NOT NULL,
    beneficiary_ref VARCHAR(128) NOT NULL,
    is_blocked BOOLEAN DEFAULT true NOT NULL,
    cooldown_until TIMESTAMP WITH TIME ZONE,
    reason VARCHAR(500) NOT NULL,
    created_by UUID REFERENCES users (id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    CONSTRAINT uq_beneficiary_rule UNIQUE (organization_id, account_ref, beneficiary_ref)
)
    """,
    """
CREATE TABLE payment_decisions (
    id UUID NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    external_tx_ref VARCHAR(128) NOT NULL,
    account_pseudonym VARCHAR(128) NOT NULL,
    beneficiary_pseudonym VARCHAR(128),
    amount NUMERIC(18, 4) NOT NULL,
    currency CHAR(3) NOT NULL,
    channel VARCHAR(32) NOT NULL,
    vendor_id UUID REFERENCES vendor_partners (id),
    decision VARCHAR(20) NOT NULL,
    risk_score NUMERIC(5, 2),
    reasons JSONB DEFAULT '[]'::jsonb NOT NULL,
    degraded BOOLEAN DEFAULT false NOT NULL,
    latency_ms NUMERIC(8, 2),
    resolution VARCHAR(16),
    resolved_by UUID REFERENCES users (id),
    resolved_at TIMESTAMP WITH TIME ZONE,
    resolution_note VARCHAR(2000),
    is_synthetic BOOLEAN DEFAULT false NOT NULL,
    decided_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_decision_ref UNIQUE (organization_id, external_tx_ref),
    CONSTRAINT ck_payment_decision CHECK (decision IN ('ALLOW', 'STEP_UP_MFA', 'HOLD_FOR_REVIEW')),
    CONSTRAINT ck_payment_resolution CHECK (resolution IN ('released', 'rejected'))
)
    """,
    "CREATE INDEX ix_decision_queue ON payment_decisions (organization_id, decision, decided_at DESC)",
]
TENANT = ["vendor_partners", "workflow_audit_events", "beneficiary_cooldowns", "payment_decisions"]
GRANTS = {"vendors:read": "View vendors and their limits", "vendors:write": "Add and change vendors"}
HOLDERS = {
    "vendors:read": ["org_owner", "org_admin", "security_lead", "security_analyst", "fraud_analyst", "auditor_readonly"],
    "vendors:write": ["org_owner", "org_admin", "security_lead"],
}


def upgrade() -> None:
    for statement in TABLES:
        op.execute(statement)
    enable_tenant_rls(TENANT)
    for table in TENANT:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO cybershield_app")
    for code, description in GRANTS.items():  # a new database already has them from migration 001
        run(f"INSERT INTO permissions (code, module, description) VALUES ('{code}', 'vendors', '{description}') ON CONFLICT (code) DO NOTHING")  # noqa: S608
        names = ", ".join(f"'{r}'" for r in HOLDERS[code])
        run(f"INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.organization_id IS NULL AND r.name IN ({names}) AND p.code = '{code}' ON CONFLICT DO NOTHING")  # noqa: S608


def downgrade() -> None:
    run("DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE module = 'vendors')")
    run("DELETE FROM permissions WHERE module = 'vendors'")
    for table in ["payment_decisions", "beneficiary_cooldowns", "workflow_audit_events", "vendor_partners"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
