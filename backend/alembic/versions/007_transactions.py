"""transactions

Revision ID: 007
"""

from migration_helpers import enable_tenant_rls, run

from alembic import op

revision = "007"
down_revision = "006"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE transactions_metadata (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID, 
    external_tx_ref VARCHAR(128) NOT NULL, 
    account_pseudonym VARCHAR(128) NOT NULL, 
    beneficiary_pseudonym VARCHAR(128), 
    amount NUMERIC(18, 4) NOT NULL, 
    currency CHAR(3) NOT NULL, 
    channel VARCHAR(32) NOT NULL, 
    merchant_category VARCHAR(64), 
    geo_country CHAR(2), 
    beneficiary_age_hours NUMERIC(10, 2), 
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    risk_score NUMERIC(5, 2), 
    anomaly_status VARCHAR(40) DEFAULT 'pending_scoring' NOT NULL, 
    scoring_mode VARCHAR(24), 
    analyst_disposition VARCHAR(32), 
    features_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_transaction_ref UNIQUE (organization_id, external_tx_ref), 
    CONSTRAINT ck_amount_positive CHECK (amount > 0), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id)
)
    """,
    """
CREATE INDEX ix_tx_account_time ON transactions_metadata (organization_id, account_pseudonym, occurred_at DESC)
    """,
    """
CREATE INDEX ix_tx_beneficiary_time ON transactions_metadata (organization_id, beneficiary_pseudonym, occurred_at DESC)
    """,
    """
CREATE INDEX ix_tx_queue ON transactions_metadata (organization_id, anomaly_status, risk_score DESC)
    """,
]

TENANT_TABLES = ["transactions_metadata"]
GRANTED = ["transactions_metadata"]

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
    for table in ["transactions_metadata"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
