"""scans findings tasks

Revision ID: 006
"""

from alembic import op

from migration_helpers import enable_tenant_rls, run

revision = "006"
down_revision = "005"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE api_endpoints (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID NOT NULL, 
    domain_id UUID, 
    method VARCHAR(10) NOT NULL, 
    path_pattern VARCHAR(512) NOT NULL, 
    base_url VARCHAR(512) NOT NULL, 
    auth_scheme VARCHAR(48) DEFAULT 'unknown' NOT NULL, 
    openapi_operation_id VARCHAR(128), 
    is_internet_facing BOOLEAN DEFAULT true NOT NULL, 
    last_scanned_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_endpoint UNIQUE (organization_id, base_url, method, path_pattern), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id), 
    FOREIGN KEY(domain_id) REFERENCES domains (id)
)
    """,
    """
CREATE INDEX ix_endpoints_asset ON api_endpoints (organization_id, asset_id)
    """,
    """
CREATE INDEX ix_endpoints_domain ON api_endpoints (domain_id)
    """,
    """
CREATE TABLE scan_jobs (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID, 
    engine VARCHAR(32) NOT NULL, 
    job_type VARCHAR(48) NOT NULL, 
    target_summary VARCHAR(255) NOT NULL, 
    authorized_by UUID, 
    config_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    status VARCHAR(24) DEFAULT 'queued' NOT NULL, 
    progress SMALLINT DEFAULT 0 NOT NULL, 
    findings_count INTEGER DEFAULT 0 NOT NULL, 
    artifact_storage_key VARCHAR(512), 
    artifact_sha256 CHAR(64), 
    error_summary TEXT, 
    started_at TIMESTAMP WITH TIME ZONE, 
    completed_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_status_values CHECK (status IN ('queued', 'running', 'completed', 'partial_failed', 'failed', 'timed_out', 'cancelled')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id), 
    FOREIGN KEY(authorized_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_scan_jobs_queue ON scan_jobs (organization_id, engine, status, created_at DESC)
    """,
    """
CREATE TABLE vulnerabilities (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID NOT NULL, 
    api_endpoint_id UUID, 
    scan_job_id UUID NOT NULL, 
    source_engine VARCHAR(32) NOT NULL, 
    vuln_type VARCHAR(32) NOT NULL, 
    finding_key CHAR(64) NOT NULL, 
    cve_id VARCHAR(32), 
    owasp_category VARCHAR(80), 
    package_name VARCHAR(200), 
    installed_version VARCHAR(64), 
    fixed_version VARCHAR(64), 
    cvss_score NUMERIC(3, 1), 
    is_kev_listed BOOLEAN DEFAULT false NOT NULL, 
    severity VARCHAR(16) NOT NULL, 
    priority_score NUMERIC(5, 2) NOT NULL, 
    title VARCHAR(255) NOT NULL, 
    remediation_text TEXT NOT NULL, 
    evidence_redacted_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    status VARCHAR(24) DEFAULT 'open' NOT NULL, 
    first_detected_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    last_detected_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    resolved_at TIMESTAMP WITH TIME ZONE, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_vulnerability_finding UNIQUE (organization_id, asset_id, finding_key), 
    CONSTRAINT ck_severity_values CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')), 
    CONSTRAINT ck_status_values CHECK (status IN ('open', 'in_progress', 'resolved', 'accepted_risk', 'false_positive')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id), 
    FOREIGN KEY(api_endpoint_id) REFERENCES api_endpoints (id), 
    FOREIGN KEY(scan_job_id) REFERENCES scan_jobs (id)
)
    """,
    """
CREATE INDEX ix_vulns_asset ON vulnerabilities (asset_id, status)
    """,
    """
CREATE INDEX ix_vulns_cve ON vulnerabilities (organization_id, cve_id)
    """,
    """
CREATE INDEX ix_vulns_queue ON vulnerabilities (organization_id, status, severity, priority_score DESC)
    """,
    """
CREATE TABLE remediation_tasks (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID, 
    incident_id UUID, 
    vulnerability_id UUID, 
    title VARCHAR(255) NOT NULL, 
    instructions TEXT NOT NULL, 
    priority VARCHAR(16) NOT NULL, 
    status VARCHAR(24) DEFAULT 'todo' NOT NULL, 
    assigned_to UUID, 
    due_at TIMESTAMP WITH TIME ZONE, 
    completed_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_priority_values CHECK (priority IN ('critical', 'high', 'medium', 'low')), 
    CONSTRAINT ck_status_values CHECK (status IN ('todo', 'in_progress', 'blocked', 'done', 'cancelled')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id), 
    FOREIGN KEY(vulnerability_id) REFERENCES vulnerabilities (id), 
    FOREIGN KEY(assigned_to) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_tasks_assignee ON remediation_tasks (assigned_to, status)
    """,
    """
CREATE INDEX ix_tasks_queue ON remediation_tasks (organization_id, status, priority, due_at)
    """,
]

TENANT_TABLES = ["api_endpoints", "scan_jobs", "vulnerabilities", "remediation_tasks"]
GRANTED = ["api_endpoints", "scan_jobs", "vulnerabilities", "remediation_tasks"]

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
    for table in ["remediation_tasks", "vulnerabilities", "scan_jobs", "api_endpoints"]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
