"""events alerts notifications

Revision ID: 003
"""

from migration_helpers import enable_tenant_rls, run

from alembic import op

revision = "003"
down_revision = "002"
branch_labels = None
depends_on = None

TABLES = [
    """
CREATE TABLE security_events (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    occurred_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID, 
    source_engine VARCHAR(32) NOT NULL, 
    event_category VARCHAR(48) NOT NULL, 
    event_type VARCHAR(64) NOT NULL, 
    severity VARCHAR(16) NOT NULL, 
    actor_ref VARCHAR(128), 
    source_ip INET, 
    geo_country CHAR(2), 
    geo_asn INTEGER, 
    device_fingerprint_hash CHAR(64), 
    ingested_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    normalized_attributes JSONB DEFAULT '{}'::jsonb NOT NULL, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    PRIMARY KEY (id, occurred_at), 
    CONSTRAINT ck_severity_values CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info'))
)
 PARTITION BY RANGE (occurred_at)
    """,
    """
CREATE INDEX ix_events_attrs ON security_events USING gin (normalized_attributes)
    """,
    """
CREATE INDEX ix_events_org_actor_time ON security_events (organization_id, actor_ref, occurred_at DESC) WHERE actor_ref IS NOT NULL
    """,
    """
CREATE INDEX ix_events_org_engine_time ON security_events (organization_id, source_engine, occurred_at DESC)
    """,
    """
CREATE INDEX ix_events_org_ip ON security_events (organization_id, source_ip)
    """,
    """
CREATE INDEX ix_events_time_brin ON security_events USING brin (occurred_at)
    """,
    """
CREATE TABLE threat_alerts (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    asset_id UUID, 
    incident_id UUID, 
    source_engine VARCHAR(32) NOT NULL, 
    rule_code VARCHAR(64) NOT NULL, 
    dedup_key CHAR(64) NOT NULL, 
    entity_ref VARCHAR(255), 
    title VARCHAR(255) NOT NULL, 
    description TEXT NOT NULL, 
    severity VARCHAR(16) NOT NULL, 
    risk_score NUMERIC(5, 2) NOT NULL, 
    confidence NUMERIC(4, 3) NOT NULL, 
    status VARCHAR(24) DEFAULT 'open' NOT NULL, 
    occurrence_count INTEGER DEFAULT 1 NOT NULL, 
    evidence_event_ids JSONB DEFAULT '[]'::jsonb NOT NULL, 
    explanation_json JSONB DEFAULT '{}'::jsonb NOT NULL, 
    first_seen_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    last_seen_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    is_synthetic BOOLEAN DEFAULT false NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_alert_score CHECK (risk_score BETWEEN 0 AND 100), 
    CONSTRAINT ck_severity_values CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')), 
    CONSTRAINT ck_status_values CHECK (status IN ('open', 'acknowledged', 'escalated', 'suppressed', 'resolved', 'false_positive', 'benign_positive', 'true_positive')), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(asset_id) REFERENCES assets (id)
)
    """,
    """
CREATE INDEX ix_alerts_entity ON threat_alerts (organization_id, entity_ref)
    """,
    """
CREATE INDEX ix_alerts_incident ON threat_alerts (incident_id)
    """,
    """
CREATE INDEX ix_alerts_queue ON threat_alerts (organization_id, status, severity, last_seen_at DESC)
    """,
    """
CREATE INDEX ix_alerts_recent ON threat_alerts (organization_id, last_seen_at DESC, id)
    """,
    """
CREATE UNIQUE INDEX uq_alerts_active_dedup ON threat_alerts (organization_id, dedup_key)
    """,
    """
CREATE TABLE risk_scores (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    entity_type VARCHAR(32) NOT NULL, 
    entity_ref VARCHAR(128) NOT NULL, 
    engine_scope VARCHAR(32) NOT NULL, 
    score NUMERIC(5, 2) NOT NULL, 
    risk_level VARCHAR(16) NOT NULL, 
    contributing_factors JSONB DEFAULT '[]'::jsonb NOT NULL, 
    calculated_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT ck_risk_score CHECK (score BETWEEN 0 AND 100), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id)
)
    """,
    """
CREATE INDEX ix_risk_entity ON risk_scores (organization_id, entity_type, entity_ref, calculated_at DESC)
    """,
    """
CREATE TABLE notifications (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    user_id UUID NOT NULL, 
    source_type VARCHAR(32) NOT NULL, 
    source_id UUID NOT NULL, 
    channel VARCHAR(24) NOT NULL, 
    priority VARCHAR(16) NOT NULL, 
    title VARCHAR(255) NOT NULL, 
    body_preview TEXT NOT NULL, 
    deep_link VARCHAR(255) NOT NULL, 
    delivery_status VARCHAR(24) DEFAULT 'queued' NOT NULL, 
    retry_count SMALLINT DEFAULT 0 NOT NULL, 
    next_attempt_at TIMESTAMP WITH TIME ZONE, 
    error_code VARCHAR(120), 
    read_at TIMESTAMP WITH TIME ZONE, 
    sent_at TIMESTAMP WITH TIME ZONE, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
)
    """,
    """
CREATE INDEX ix_notifications_delivery ON notifications (delivery_status, created_at)
    """,
    """
CREATE INDEX ix_notifications_inbox ON notifications (organization_id, user_id, read_at, created_at DESC)
    """,
    """
CREATE TABLE notification_preferences (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    user_id UUID NOT NULL, 
    channel VARCHAR(24) NOT NULL, 
    min_severity VARCHAR(16) DEFAULT 'high' NOT NULL, 
    digest_mode VARCHAR(24) DEFAULT 'immediate' NOT NULL, 
    quiet_hours_json JSONB, 
    enabled BOOLEAN DEFAULT true NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    CONSTRAINT uq_notification_pref UNIQUE (organization_id, user_id, channel), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE
)
    """,
    """
CREATE TABLE suppression_rules (
    id UUID DEFAULT gen_random_uuid() NOT NULL, 
    organization_id UUID NOT NULL, 
    rule_code VARCHAR(64) NOT NULL, 
    entity_ref VARCHAR(255), 
    reason TEXT NOT NULL, 
    created_by UUID, 
    expires_at TIMESTAMP WITH TIME ZONE NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    PRIMARY KEY (id), 
    FOREIGN KEY(organization_id) REFERENCES organizations (id), 
    FOREIGN KEY(created_by) REFERENCES users (id)
)
    """,
    """
CREATE INDEX ix_suppression_lookup ON suppression_rules (organization_id, rule_code, expires_at)
    """,
]

TENANT_TABLES = [
    "security_events",
    "threat_alerts",
    "risk_scores",
    "notifications",
    "notification_preferences",
    "suppression_rules",
]
GRANTED = [
    "security_events",
    "threat_alerts",
    "risk_scores",
    "notifications",
    "notification_preferences",
    "suppression_rules",
]

BEFORE = r"""

"""

AFTER = r"""
-- Partitions get no grants of their own, so tenants can only be read through the RLS-protected parent.
CREATE FUNCTION ensure_event_partitions(months_back integer, months_ahead integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE start_month date; part text; made integer := 0;
BEGIN
  IF months_back NOT BETWEEN 0 AND 24 OR months_ahead NOT BETWEEN 0 AND 24 THEN RAISE EXCEPTION 'out of range'; END IF;
  FOR i IN -months_back..months_ahead LOOP
    start_month := (date_trunc('month', now() AT TIME ZONE 'UTC') + make_interval(months => i))::date;
    part := 'security_events_' || to_char(start_month, 'YYYY_MM');
    IF to_regclass(part) IS NULL THEN
      EXECUTE format('CREATE TABLE %I PARTITION OF security_events FOR VALUES FROM (%L) TO (%L)', part,
        start_month::text || ' 00:00:00+00', (start_month + interval '1 month')::date::text || ' 00:00:00+00');
      EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', part);
      EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', part);
      made := made + 1;
    END IF;
  END LOOP;
  RETURN made;
END $$;
CREATE FUNCTION drop_event_partitions_before(cutoff date) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp AS $$
DECLARE part record; dropped integer := 0;
BEGIN
  IF cutoff > (now() - interval '180 days')::date THEN RAISE EXCEPTION 'refusing to drop partitions newer than 180 days'; END IF;
  FOR part IN SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
    WHERE i.inhparent = 'security_events'::regclass AND c.relname ~ '^security_events_[0-9]{4}_[0-9]{2}$'
      AND to_date(right(c.relname, 7), 'YYYY_MM') + interval '1 month' <= cutoff LOOP
    EXECUTE format('DROP TABLE %I', part.relname);
    dropped := dropped + 1;
  END LOOP;
  RETURN dropped;
END $$;
REVOKE ALL ON FUNCTION ensure_event_partitions(integer, integer), drop_event_partitions_before(date) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ensure_event_partitions(integer, integer), drop_event_partitions_before(date) TO cybershield_app;
SELECT ensure_event_partitions(6, 3);
CREATE TABLE security_events_default PARTITION OF security_events DEFAULT;
ALTER TABLE security_events_default ENABLE ROW LEVEL SECURITY;
ALTER TABLE security_events_default FORCE ROW LEVEL SECURITY;
"""

DOWN = r"""
DROP FUNCTION IF EXISTS ensure_event_partitions(integer, integer);
DROP FUNCTION IF EXISTS drop_event_partitions_before(date);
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
    for table in [
        "suppression_rules",
        "notification_preferences",
        "notifications",
        "risk_scores",
        "threat_alerts",
        "security_events",
    ]:
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
