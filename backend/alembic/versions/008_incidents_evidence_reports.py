"""incidents evidence reports

Revision ID: 008
"""

from alembic import op

from migration_helpers import enable_tenant_rls, run

revision = "008"
down_revision = "007"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE incidents (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    incident_number VARCHAR(32) NOT NULL, 
    title VARCHAR(255) NOT NULL, 
    summary TEXT NOT NULL, 
    ai_investigation_brief TEXT, 
    severity VARCHAR(16) NOT NULL, 
    priority VARCHAR(8) NOT NULL, 
    correlation_confidence NUMERIC(4, 3), 
    correlation_rule VARCHAR(32), 
    primary_entity VARCHAR(255), 
    asset_id UUID, 
    status VARCHAR(24) DEFAULT 'open' NOT NULL, 
    assigned_to UUID, 
    created_by UUID, 
    closing_disposition VARCHAR(32), 
    resolution_summary TEXT, 
    version INTEGER DEFAULT 1 NOT NULL, 
    escalated_at TIMESTAMP WITH TIME ZONE, 
    acknowledged_at TIMESTAMP WITH TIME ZONE, 
    contained_at TIMESTAMP WITH TIME ZONE, 
    resolved_at TIMESTAMP WITH TIME ZONE, 
    closed_at TIMESTAMP WITH TIME ZONE, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_org_incident_number UNIQUE (organization_id, incident_number), 
    CONSTRAINT ck_severity_values CHECK (severity IN ('critical', 'high', 'medium', 'low')), 
    CONSTRAINT ck_priority_values CHECK (priority IN ('P1', 'P2', 'P3', 'P4')), 
    CONSTRAINT ck_status_values CHECK (status IN ('open', 'triaging', 'investigating', 'contained', 'resolved', 'closed')), 
    CONSTRAINT ck_incident_confidence CHECK (correlation_confidence BETWEEN 0 AND 1), 
    CONSTRAINT ck_incident_closure CHECK (status <> 'closed' OR (closing_disposition IS NOT NULL AND length(resolution_summary) >= 20)), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id), 
    FOREIGN KEY(assigned_to) REFERENCES users (id), 
    FOREIGN KEY(created_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_incidents_assignee ON incidents (organization_id, assigned_to, status)
    """,
    """
CREATE INDEX ix_incidents_queue ON incidents (organization_id, status, priority, created_at DESC)
    """,
    """
CREATE TABLE incident_evidence (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    incident_id UUID NOT NULL, 
    evidence_type VARCHAR(32) NOT NULL, 
    title VARCHAR(200) NOT NULL, 
    description TEXT, 
    storage_object_key VARCHAR(512), 
    sha256_digest CHAR(64), 
    metadata_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    added_by UUID, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(incident_id) REFERENCES incidents (id) ON DELETE CASCADE, 
    FOREIGN KEY(added_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_evidence_incident ON incident_evidence (organization_id, incident_id, created_at)
    """,
    """
CREATE TABLE report_schedules (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    report_type VARCHAR(48) NOT NULL, 
    format VARCHAR(8) NOT NULL, 
    cadence VARCHAR(16) NOT NULL, 
    created_by UUID NOT NULL, 
    enabled BOOLEAN DEFAULT true NOT NULL, 
    next_run_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    last_run_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_cadence_values CHECK (cadence IN ('weekly', 'monthly')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(created_by) REFERENCES users (id)
)
    """,
]

TENANT_TABLES = ["incidents", "incident_evidence", "report_schedules"]
GRANTED = ["incidents", "incident_evidence", "report_schedules"]

BEFORE = r"""

"""

AFTER = r"""
ALTER TABLE threat_alerts ADD CONSTRAINT fk_alerts_incident FOREIGN KEY (incident_id) REFERENCES incidents(id);
ALTER TABLE remediation_tasks ADD CONSTRAINT fk_tasks_incident FOREIGN KEY (incident_id) REFERENCES incidents(id);
-- Evidence is immutable once stored: the application role may add and read it, nothing else.
REVOKE UPDATE, DELETE ON incident_evidence FROM cybershield_app;
"""

DOWN = r"""
ALTER TABLE threat_alerts DROP CONSTRAINT IF EXISTS fk_alerts_incident;
ALTER TABLE remediation_tasks DROP CONSTRAINT IF EXISTS fk_tasks_incident;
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
    for table in ["report_schedules", "incident_evidence", "incidents"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
