export const ROLE_LABELS: Record<string, string> = {
  org_owner: "Organisation Owner", org_admin: "Organisation Admin", security_lead: "Security Lead", security_analyst: "Security Analyst", fraud_analyst: "Fraud Analyst", auditor_readonly: "Compliance Auditor",
};
export const ROLE_OPTIONS = ["security_analyst", "security_lead", "fraud_analyst", "auditor_readonly", "org_admin", "org_owner"].map((value) => ({ value, label: ROLE_LABELS[value] }));
