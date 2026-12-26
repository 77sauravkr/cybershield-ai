"""shared catalogues

Revision ID: 009
"""

from migration_helpers import enable_tenant_rls, run

from alembic import op

revision = "009"
down_revision = "008"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE kev_catalog (
    cve_id VARCHAR(32) NOT NULL, 
    vendor VARCHAR(200) NOT NULL, 
    product VARCHAR(200) NOT NULL, 
    name VARCHAR(300) NOT NULL, 
    date_added DATE, 
    due_date DATE, 
    known_ransomware BOOLEAN DEFAULT false NOT NULL, 
    PRIMARY KEY (cve_id)
)
    """,
    """
CREATE TABLE vuln_advisories (
    id VARCHAR(64) NOT NULL, 
    cve_id VARCHAR(32), 
    cvss_score NUMERIC(3, 1), 
    cvss_vector VARCHAR(120), 
    summary TEXT NOT NULL, 
    source VARCHAR(16) NOT NULL, 
    details_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    fetched_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id)
)
    """,
    """
CREATE INDEX ix_vuln_advisories_cve_id ON vuln_advisories (cve_id)
    """,
    """
CREATE TABLE threat_indicators (
    ioc_type VARCHAR(16) NOT NULL, 
    value VARCHAR(255) NOT NULL, 
    source VARCHAR(48) NOT NULL, 
    reputation_score INTEGER DEFAULT 0 NOT NULL, 
    tags JSONB DEFAULT '[]'::jsonb NOT NULL, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (ioc_type, value, source)
)
    """,
    """
CREATE TABLE feed_status (
    feed VARCHAR(32) NOT NULL, 
    last_success_at TIMESTAMP WITH TIME ZONE, 
    last_attempt_at TIMESTAMP WITH TIME ZONE, 
    record_count INTEGER DEFAULT 0 NOT NULL, 
    last_error TEXT, 
    PRIMARY KEY (feed)
)
    """,
    """
CREATE TABLE demo_inquiries (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    full_name VARCHAR(150) NOT NULL, 
    work_email VARCHAR(254) NOT NULL, 
    organization_name VARCHAR(200) NOT NULL, 
    industry_vertical VARCHAR(32) NOT NULL, 
    estimated_assets VARCHAR(32), 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id)
)
    """,
]

TENANT_TABLES = []
GRANTED = ["kev_catalog", "vuln_advisories", "threat_indicators", "feed_status", "demo_inquiries"]

BEFORE = r"""

"""

AFTER = r"""
-- These catalogues hold only public data, so they carry no organisation id and no tenant policy.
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
    for table in ["demo_inquiries", "feed_status", "threat_indicators", "vuln_advisories", "kev_catalog"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
