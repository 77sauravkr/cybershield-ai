"""Canonical permissions and the seven system roles. Migration 001 seeds the database from a frozen copy of this."""

PERMISSIONS: dict[str, str] = {
    "org:read": "View organisation profile and settings",
    "org:update": "Change organisation settings and ingestion keys",
    "members:read": "View the member directory",
    "members:write": "Invite, change and remove members",
    "assets:read": "View assets and attack surface",
    "assets:tag": "Change asset tags",
    "assets:write": "Create, edit and archive assets",
    "domains:manage": "Register and verify domains",
    "bankshield:read": "View BankShield activity",
    "bankshield:ingest": "Send authentication telemetry",
    "alerts:triage": "Acknowledge, suppress and escalate alerts",
    "leakwatch:read": "View breach exposures",
    "leakwatch:manage": "Change monitoring and remediation status",
    "api_guardian:read": "View API inventory and findings",
    "api_guardian:write": "Import and register endpoints",
    "api_guardian:scan": "Launch authorised API scans",
    "api_guardian:ingest": "Send API traffic metadata",
    "fraudsense:read": "View transaction anomalies",
    "fraudsense:ingest": "Send transaction metadata",
    "fraudsense:review": "Record fraud review decisions",
    "auditor:read": "View audit findings",
    "auditor:scan": "Launch audit jobs",
    "intelligence:read": "View the intelligence hub",
    "intelligence:correlate": "Run correlation sweeps",
    "incidents:read": "View incidents",
    "incidents:write": "Create, update and add evidence to incidents",
    "incidents:assign": "Assign incidents",
    "incidents:close": "Close incidents",
    "soar:request": "Request a containment action",
    "soar:approve": "Approve a containment action",
    "reports:read": "View and download reports",
    "reports:write": "Generate and schedule reports",
    "integrations:read": "View integration status",
    "integrations:write": "Configure integrations",
    "integrations:ingest": "Send alerts from other security tools",
    "vendors:read": "View vendors and their limits",
    "vendors:write": "Add and change vendors",
    "deception:read": "View decoys",
    "deception:manage": "Place and remove decoys",
    "notifications:policy": "Change tenant escalation policy",
    "audit:read": "View the audit log",
    "platform:admin": "Operate the platform console",
}

_READ = {
    "vendors:read",     "org:read", "assets:read", "bankshield:read", "leakwatch:read", "api_guardian:read", "fraudsense:read",
    "auditor:read", "intelligence:read", "incidents:read", "reports:read",
}  # fmt: skip
_TENANT = set(PERMISSIONS) - {"platform:admin"}

ROLES: dict[str, tuple[str, str, set[str]]] = {
    "org_owner": ("Organisation Owner", "Full control of the organisation.", _TENANT),
    "org_admin": (
        "Organisation Admin",
        "Manages people, settings and integrations.",
        (_READ - {"bankshield:read", "fraudsense:read"})
        | {
            "org:update", "members:read", "members:write", "assets:tag", "assets:write", "domains:manage",
            "leakwatch:manage", "api_guardian:write", "api_guardian:scan", "auditor:scan", "integrations:read",
            "integrations:write", "notifications:policy", "reports:write", "vendors:write", "deception:read",
        },
    ),
    "security_lead": (
        "Security Lead",
        "Runs detection and incident response.",
        _TENANT - {"org:update", "members:write", "audit:read", "bankshield:ingest", "fraudsense:ingest", "api_guardian:ingest", "integrations:ingest"},
    ),
    "security_analyst": (
        "Security Analyst",
        "Triages alerts and investigates.",
        _READ
        | {
            "assets:tag", "alerts:triage", "leakwatch:manage", "api_guardian:write", "api_guardian:scan",
            "auditor:scan", "intelligence:correlate", "incidents:write", "soar:request", "fraudsense:review", "deception:read",
        },
    ),
    "fraud_analyst": (
        "Fraud Analyst",
        "Reviews transaction anomalies.",
        {
            "org:read", "assets:read", "fraudsense:read", "fraudsense:review", "intelligence:read", "incidents:read",
            "incidents:write", "reports:read", "alerts:triage", "vendors:read",
        },
    ),
    "auditor_readonly": (
        "Compliance Auditor",
        "Read-only access and audit exports.",
        _READ | {"members:read", "integrations:read", "audit:read", "reports:write"},
    ),
    "platform_super_admin": ("Platform Super Admin", "Operates the SaaS platform. No tenant data.", {"platform:admin"}),
}  # fmt: skip

PRIVILEGED_ROLES = {"org_owner", "org_admin", "security_lead", "platform_super_admin"}
API_KEY_SCOPES = {"bankshield:ingest", "fraudsense:ingest", "api_guardian:ingest", "integrations:ingest", "auditor:scan", "auditor:read"}
