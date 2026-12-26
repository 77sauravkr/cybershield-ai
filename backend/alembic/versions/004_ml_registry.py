"""ml registry

Revision ID: 004
"""

from alembic import op

from migration_helpers import enable_tenant_rls, run

revision = "004"
down_revision = "003"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE model_versions (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    model_name VARCHAR(64) NOT NULL, 
    engine VARCHAR(32) NOT NULL, 
    version VARCHAR(32) NOT NULL, 
    algorithm VARCHAR(48) NOT NULL, 
    artifact_s3_key VARCHAR(512) NOT NULL, 
    artifact_sha256 CHAR(64) NOT NULL, 
    feature_schema_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    metrics_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    training_data_note TEXT NOT NULL, 
    deployment_stage VARCHAR(24) DEFAULT 'staged' NOT NULL, 
    promoted_by UUID, 
    promoted_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_model_version UNIQUE (model_name, version), 
    CONSTRAINT ck_deployment_stage_values CHECK (deployment_stage IN ('staged', 'shadow', 'canary', 'production', 'retired')), 
    FOREIGN KEY(promoted_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_model_stage ON model_versions (engine, deployment_stage)
    """,
    """
CREATE TABLE model_predictions (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    model_version_id UUID NOT NULL, 
    engine VARCHAR(32) NOT NULL, 
    subject_type VARCHAR(32) NOT NULL, 
    subject_id UUID NOT NULL, 
    raw_anomaly_score NUMERIC(6, 5) NOT NULL, 
    normalized_risk_score NUMERIC(5, 2) NOT NULL, 
    explanation_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    inference_ms INTEGER DEFAULT 0 NOT NULL, 
    analyst_feedback VARCHAR(32), 
    feedback_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(model_version_id) REFERENCES model_versions (id)
)
    """,
    """
CREATE INDEX ix_predictions_feedback ON model_predictions (model_version_id, analyst_feedback)
    """,
    """
CREATE INDEX ix_predictions_org_engine ON model_predictions (organization_id, engine, created_at DESC)
    """,
    """
CREATE INDEX ix_predictions_subject ON model_predictions (subject_id)
    """,
]

TENANT_TABLES = ["model_predictions"]
GRANTED = ["model_versions", "model_predictions"]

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
    for table in ["model_predictions", "model_versions"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
