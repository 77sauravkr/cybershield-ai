"""resilience: decoys and a customer's own encryption key

Revision ID: 014
"""

from migration_helpers import run

from alembic import op

revision = "014"
down_revision = "013"
branch_labels = None
depends_on = None

UP = r"""
CREATE TABLE canary_traps (
    id UUID DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    trap_type VARCHAR(16) NOT NULL,
    label VARCHAR(120) NOT NULL,
    placed_at VARCHAR(255) NOT NULL,
    trap_token_hash CHAR(64) NOT NULL UNIQUE,
    hint VARCHAR(40) NOT NULL,
    trigger_count INTEGER DEFAULT 0 NOT NULL,
    last_triggered_at TIMESTAMP WITH TIME ZONE,
    last_source_ip INET,
    active BOOLEAN DEFAULT true NOT NULL,
    created_by UUID REFERENCES users (id),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    CONSTRAINT ck_trap_type CHECK (trap_type IN ('api_key', 'url'))
);
CREATE INDEX ix_traps_org ON canary_traps (organization_id, active);
ALTER TABLE canary_traps ENABLE ROW LEVEL SECURITY;
ALTER TABLE canary_traps FORCE ROW LEVEL SECURITY;
CREATE POLICY trap_all ON canary_traps FOR ALL USING (organization_id = app_current_org_id() OR trap_token_hash = app_lookup_hash()) WITH CHECK (organization_id = app_current_org_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON canary_traps TO cybershield_app;
ALTER TABLE organizations ADD COLUMN encryption_key_arn VARCHAR(2048);
"""
GRANTS = {"deception:read": "View decoys", "deception:manage": "Place and remove decoys"}
HOLDERS = {"deception:read": ["org_owner", "org_admin", "security_lead", "security_analyst"], "deception:manage": ["org_owner", "security_lead"]}


def upgrade() -> None:
    run(UP)
    for code, description in GRANTS.items():
        run(f"INSERT INTO permissions (code, module, description) VALUES ('{code}', 'deception', '{description}') ON CONFLICT (code) DO NOTHING")  # noqa: S608
        names = ", ".join(f"'{r}'" for r in HOLDERS[code])
        run(f"INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.organization_id IS NULL AND r.name IN ({names}) AND p.code = '{code}' ON CONFLICT DO NOTHING")  # noqa: S608


def downgrade() -> None:
    run("DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE module = 'deception')")
    run("DELETE FROM permissions WHERE module = 'deception'")
    op.execute("ALTER TABLE organizations DROP COLUMN encryption_key_arn")
    op.execute("DROP TABLE IF EXISTS canary_traps CASCADE")
