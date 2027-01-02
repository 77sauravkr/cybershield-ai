/** Shapes of the API answers. Kept by hand next to the OpenAPI schema, which describes request bodies only. */
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Engine = "bankshield" | "leakwatch" | "api_guardian" | "fraudsense" | "securebank_auditor" | "intelligence_hub";

export interface OrgRef { id: string; name: string; slug: string; status: string; plan_tier: string; roles: string[]; timezone: string }
export interface Me {
  id: string; email: string; full_name: string; mfa_enabled: boolean; backup_codes_left: number; is_platform_admin: boolean; last_login_at: string | null;
  organizations: OrgRef[]; organization_id: string | null; roles: string[]; permissions: string[]; mfa_verified: boolean;
}
export interface Factor { feature: string; label: string; value: number | null; contribution: number }
export interface RuleHit { code: string; score: number; reason: string }
export interface Explanation {
  top_features?: Factor[]; rule_hits?: RuleHit[]; components?: Record<string, number>; scoring_mode?: string; model_version?: string; ml_anomaly_score?: number;
  computed_velocity_kmh?: number; source_ip?: string; actor_ref?: string; [key: string]: unknown;
}
export interface Alert {
  id: string; source_engine: Engine; rule_code: string; title: string; description: string; severity: Severity; risk_score: number; confidence: number; status: string;
  occurrence_count: number; entity_ref: string; asset_id: string | null; incident_id: string | null; evidence_event_ids: string[]; explanation: Explanation;
  first_seen_at: string; last_seen_at: string; is_synthetic: boolean;
}
export interface SecurityEvent {
  id: string; source_engine: Engine; event_category: string; event_type: string; severity: Severity; actor_ref: string | null; asset_id: string | null; source_ip: string | null;
  geo_country: string | null; geo_asn: number | null; device_fingerprint_hash: string | null; occurred_at: string; ingested_at: string; risk_score: number | null;
  normalized_attributes: Record<string, unknown>; is_synthetic: boolean;
}
export interface Posture { open_vulnerabilities: number; critical_vulnerabilities: number; kev: number; open_alerts: number; open_exposures: number; risk_score: number }
export interface Asset {
  id: string; name: string; asset_type: string; environment: string; criticality: Severity; exposure: string; owner_team: string | null; parent_asset_id: string | null;
  tags: string[]; members: string[]; is_synthetic: boolean; archived_at: string | null; created_at: string; posture: Posture;
}
export interface AssetDetail extends Asset { children: { id: string; name: string; asset_type: string }[]; timeline: { at: string; kind?: string; title: string; engine?: string; severity?: Severity }[] }
export interface Domain {
  domain_id: string; asset_id: string; domain_name: string; verification_status: string; verification_method: string; txt_record_host: string; txt_record_value: string; http_url: string;
  verified_at: string | null; monitoring_enabled: boolean; scan_frequency_hours: number; last_checked_at: string | null; last_check_error: string | null; open_exposures: number; is_synthetic: boolean;
}
export interface Exposure {
  id: string; domain_id: string; domain_name: string; exposed_identifier: string; breach_name: string; breach_date: string | null; source_provider: string; exposed_data_classes: string[];
  severity: Severity; exposure_score: number; remediation_status: string; remediation_notes: string | null; detected_at: string; resolved_at: string | null; is_synthetic: boolean;
}
export interface Endpoint {
  id: string; asset_id: string; asset_name: string; method: string; path_pattern: string; base_url: string; auth_scheme: string; is_internet_facing: boolean; domain_verified: boolean;
  last_scanned_at: string | null; open_findings: number;
}
export interface ScanJob {
  job_id: string; scan_id: string; engine: string; job_type: string; status: string; progress: number; target_summary: string; asset_id: string | null; findings_count: number;
  artifact_sha256: string | null; error_summary: string | null; config: Record<string, unknown>; created_at: string; started_at: string | null; completed_at: string | null;
}
export interface Vulnerability {
  id: string; source_engine: Engine; vuln_type: string; cve_id: string | null; owasp_category: string | null; package_name: string | null; installed_version: string | null; fixed_version: string | null;
  cvss_score: number | null; is_kev_listed: boolean; severity: Severity; priority_score: number; title: string; remediation_text: string; evidence_redacted: Record<string, unknown>; status: string;
  asset_id: string; asset_name: string | null; endpoint: string | null; first_detected_at: string; last_detected_at: string; resolved_at: string | null; is_synthetic: boolean;
}
export interface FraudCase {
  case_id: string; transaction_id: string; external_tx_ref: string; account_pseudonym: string; beneficiary_pseudonym: string | null; amount: number; currency: string; channel: string;
  merchant_category: string | null; geo_country: string | null; beneficiary_age_hours: number | null; occurred_at: string; anomaly_risk_score: number; label: string; confirmed_fraud: boolean;
  analyst_disposition: string | null; scoring_mode: string; model_version: string | null; explanation: Explanation; is_synthetic: boolean;
  baseline?: { occurred_at: string; amount: number; risk_score: number }[]; linked_auth_alerts?: { id: string; title: string; severity: Severity; risk_score: number; last_seen_at: string }[];
}
export interface Incident {
  id: string; incident_number: string; title: string; summary: string; severity: Severity; priority: string; status: string; correlation_confidence: number | null; correlation_rule: string | null;
  primary_entity: string | null; asset_id: string | null; assigned_to: string | null; assignee_name: string | null; version: number; closing_disposition: string | null; resolution_summary: string | null;
  acknowledged_at: string | null; contained_at: string | null; resolved_at: string | null; closed_at: string | null; escalated_at: string | null; created_at: string; updated_at: string;
  is_synthetic: boolean; sla: { triage_due_at: string | null; breached: boolean } | null; regulatory: { assessment_due_at: string; note: string } | null; allowed_next: string[];
}
export interface Evidence { id: string; evidence_type: string; title: string; description: string | null; sha256_digest: string | null; has_file: boolean; metadata: Record<string, unknown>; added_by: string; created_at: string }
export interface TimelineItem { at: string; kind: string; title: string; engine: Engine | null; severity: Severity | null; by: string; description: string | null }
export interface Brief { summary_source: string; narrative: string; cited_evidence_ids: string[]; recommended_next_steps: string[]; status_disclaimer: string }
export interface Task {
  id: string; title: string; instructions: string; priority: Severity; status: string; assigned_to: string | null; assignee_name: string | null; asset_id: string | null; incident_id: string | null;
  vulnerability_id: string | null; due_at: string | null; completed_at: string | null; created_at: string; overdue: boolean;
}
export interface IncidentDetail extends Incident { evidence: Evidence[]; timeline: TimelineItem[]; tasks: Task[]; brief: Brief | null; pivots: { label: string; href: string }[] }
export interface Member { user_id: string; email: string; full_name: string; status: string; mfa_enabled: boolean; last_login_at: string | null; roles: string[] }
export interface Members { members: Member[]; pending_invites: { membership_id: string; email: string; full_name: string; roles: string[]; expires_at: string }[] }
export interface Notification { id: string; title: string; priority: string; body_preview: string | null; deep_link: string | null; read_at: string | null; created_at: string; source_type: string }
export interface PaymentPolicy { step_up_amount: number; hold_amount: number; cooldown_hours: number; max_transfers_per_hour: number; step_up_score: number; hold_score: number; on_timeout: "allow" | "step_up" | "hold" }
export interface Organisation {
  id: string; name: string; slug: string; industry_type: string; plan_tier: string; status: string; default_timezone: string; event_retention_days: number; audit_retention_days: number; created_at: string;
  settings: {
    escalation: { p1_minutes: number; p2_minutes: number }; show_synthetic: boolean; mfa_required_all: boolean; session_timeout_minutes: number;
    admin_ip_allowlist?: string[]; mask_identifiers_for_auditor?: boolean; llm_brief_enabled?: boolean; payment_policy?: Partial<PaymentPolicy>;
  };
}
