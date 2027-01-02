"""fusion: mule clusters, shadow APIs, lookalike domains, own indicators

Revision ID: 013
"""

from migration_helpers import enable_tenant_rls, run

from alembic import op

revision = "013"
down_revision = "012"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE mule_clusters (
    id UUID DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    cluster_hash CHAR(64) NOT NULL,
    hops SMALLINT NOT NULL,
    node_refs JSONB DEFAULT '[]'::jsonb NOT NULL,
    edges JSONB DEFAULT '[]'::jsonb NOT NULL,
    shared_signals JSONB DEFAULT '[]'::jsonb NOT NULL,
    total_amount NUMERIC(18, 2) DEFAULT 0 NOT NULL,
    risk_score NUMERIC(5, 2) NOT NULL,
    status VARCHAR(24) DEFAULT 'open' NOT NULL,
    status_note VARCHAR(2000),
    decided_by UUID REFERENCES users (id),
    export_status VARCHAR(16) DEFAULT 'none' NOT NULL,
    first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    is_synthetic BOOLEAN DEFAULT false NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    CONSTRAINT uq_mule_cluster UNIQUE (organization_id, cluster_hash),
    CONSTRAINT ck_mule_status CHECK (status IN ('open', 'confirmed_by_analyst', 'dismissed')),
    CONSTRAINT ck_mule_export CHECK (export_status IN ('none', 'exported'))
)
    """,
    "CREATE INDEX ix_mule_queue ON mule_clusters (organization_id, status, risk_score DESC)",
    """
CREATE TABLE discovered_shadow_apis (
    id UUID DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    host VARCHAR(253) DEFAULT '' NOT NULL,
    method VARCHAR(10) NOT NULL,
    normalized_path VARCHAR(512) NOT NULL,
    kind VARCHAR(16) DEFAULT 'undocumented' NOT NULL,
    status VARCHAR(16) DEFAULT 'new' NOT NULL,
    sample_status_codes JSONB DEFAULT '[]'::jsonb NOT NULL,
    hit_count BIGINT DEFAULT 0 NOT NULL,
    bola_suspect_count INTEGER DEFAULT 0 NOT NULL,
    first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL,
    CONSTRAINT uq_shadow_api UNIQUE (organization_id, host, method, normalized_path),
    CONSTRAINT ck_shadow_kind CHECK (kind IN ('undocumented', 'retired')),
    CONSTRAINT ck_shadow_status CHECK (status IN ('new', 'documented', 'retired', 'ignored'))
)
    """,
    """
CREATE TABLE lookalike_domains (
    id UUID DEFAULT gen_random_uuid() NOT NULL PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id),
    source_domain_id UUID NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
    lookalike_domain VARCHAR(253) NOT NULL,
    reason VARCHAR(255) NOT NULL,
    score SMALLINT NOT NULL,
    issuer_ca VARCHAR(255),
    certificate_from TIMESTAMP WITH TIME ZONE,
    detected_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    takedown_status VARCHAR(16) DEFAULT 'new' NOT NULL,
    note VARCHAR(1000),
    is_synthetic BOOLEAN DEFAULT false NOT NULL,
    CONSTRAINT uq_lookalike UNIQUE (organization_id, lookalike_domain),
    CONSTRAINT ck_takedown CHECK (takedown_status IN ('new', 'reported', 'taken_down', 'ours', 'harmless'))
)
    """,
    """
CREATE TABLE org_threat_indicators (
    organization_id UUID NOT NULL REFERENCES organizations (id),
    ioc_type VARCHAR(16) NOT NULL,
    value VARCHAR(255) NOT NULL,
    source VARCHAR(80) NOT NULL,
    reputation_score SMALLINT NOT NULL,
    tags JSONB DEFAULT '[]'::jsonb NOT NULL,
    valid_until TIMESTAMP WITH TIME ZONE,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL,
    PRIMARY KEY (organization_id, ioc_type, value, source)
)
    """,
    "ALTER TABLE domains ADD COLUMN known_issuers JSONB DEFAULT '[]'::jsonb NOT NULL",
    "ALTER TABLE domains ADD COLUMN certificates_checked_at TIMESTAMP WITH TIME ZONE",
]
TENANT = ["mule_clusters", "discovered_shadow_apis", "lookalike_domains", "org_threat_indicators"]
GRANTS = {"api_guardian:ingest": ("api_guardian", "Send API traffic metadata"), "integrations:ingest": ("integrations", "Send alerts from other security tools")}


def upgrade() -> None:
    for statement in TABLES:
        op.execute(statement)
    enable_tenant_rls(TENANT)
    for table in TENANT:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {table} TO cybershield_app")
    for code, (module, description) in GRANTS.items():
        run(f"INSERT INTO permissions (code, module, description) VALUES ('{code}', '{module}', '{description}') ON CONFLICT (code) DO NOTHING")  # noqa: S608
        run(f"INSERT INTO role_permissions SELECT r.id, p.id FROM roles r, permissions p WHERE r.organization_id IS NULL AND r.name = 'org_owner' AND p.code = '{code}' ON CONFLICT DO NOTHING")  # noqa: S608


def downgrade() -> None:
    codes = ", ".join(f"'{c}'" for c in GRANTS)
    run(f"DELETE FROM role_permissions WHERE permission_id IN (SELECT id FROM permissions WHERE code IN ({codes}))")  # noqa: S608
    run(f"DELETE FROM permissions WHERE code IN ({codes})")  # noqa: S608
    run("ALTER TABLE domains DROP COLUMN certificates_checked_at, DROP COLUMN known_issuers")
    for table in reversed(TENANT):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
