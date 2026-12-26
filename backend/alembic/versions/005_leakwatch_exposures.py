"""leakwatch exposures

Revision ID: 005
"""

from migration_helpers import enable_tenant_rls, run

from alembic import op

revision = "005"
down_revision = "004"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE exposed_assets (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    domain_id UUID NOT NULL, 
    asset_id UUID, 
    exposed_identifier VARCHAR(255) NOT NULL, 
    identifier_hash CHAR(64) NOT NULL, 
    breach_name VARCHAR(160) NOT NULL, 
    breach_date DATE, 
    source_provider VARCHAR(64) NOT NULL, 
    exposed_data_classes JSONB DEFAULT '[]'::jsonb NOT NULL, 
    severity VARCHAR(16) NOT NULL, 
    exposure_score NUMERIC(5, 2) DEFAULT 0 NOT NULL, 
    remediation_status VARCHAR(24) DEFAULT 'open' NOT NULL, 
    remediation_notes TEXT, 
    detected_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    resolved_at TIMESTAMP WITH TIME ZONE, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_exposure UNIQUE (organization_id, domain_id, identifier_hash, breach_name), 
    CONSTRAINT ck_remediation_status_values CHECK (remediation_status IN ('open', 'notified_user', 'password_reset_confirmed', 'false_positive')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(domain_id) REFERENCES domains (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id)
)
    """,
    """
CREATE INDEX ix_exposures_domain ON exposed_assets (domain_id)
    """,
    """
CREATE INDEX ix_exposures_queue ON exposed_assets (organization_id, remediation_status, severity)
    """,
]

TENANT_TABLES = ["exposed_assets"]
GRANTED = ["exposed_assets"]

BEFORE = r"""

"""

AFTER = r"""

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
    for table in ["exposed_assets"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
