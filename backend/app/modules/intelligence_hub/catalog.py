"""Declarative correlation rules. A rule names the signals that must meet; it never states that a breach happened."""

from dataclasses import dataclass

ANY: frozenset[str] = frozenset()
STUFFING = frozenset({"BS_CREDENTIAL_STUFFING_IP", "BS_BRUTE_FORCE_ACCOUNT", "BS_SUCCESS_AFTER_BURST", "BS_DEVICE_FANOUT"})


@dataclass(frozen=True)
class Slot:
    engine: str
    rules: frozenset[str] = ANY  # empty means any rule of that engine
    min_score: float = 40


@dataclass(frozen=True)
class CorrelationRule:
    code: str
    title: str
    meaning: str
    slots: tuple[Slot, ...]
    window_hours: int
    link: str  # "actor": the same account or identity; "asset": the same asset group
    base: float
    steps: tuple[str, ...]


RULES = (
    CorrelationRule("CORR-001", "Credential exposure, unusual sign-in and exposed API", "An exposed identity, a risky sign-in and a weak API meet on one asset group.", (Slot("leakwatch"), Slot("bankshield", min_score=60), Slot("api_guardian")), 24, "asset", 0.62, ("Revoke active sessions and rotate credentials for {entity}", "Limit access to the affected API and fix the listed weakness", "Review FraudSense transactions for linked accounts over the last 24 hours")),
    CorrelationRule("CORR-002", "Risky sign-in followed by an unusual transfer", "The same account had a risky sign-in and an unusual transfer within hours.", (Slot("bankshield", min_score=60), Slot("fraudsense", min_score=70)), 6, "actor", 0.62, ("Hold further transfers from {entity} while the customer is contacted", "End active sessions for {entity} and require two-step verification", "Check the beneficiary for payments from other accounts")),
    CorrelationRule("CORR-003", "Exploited vulnerability and sign-in spike on one asset", "An internet-facing asset with a known exploited vulnerability is also seeing sign-in attacks.", (Slot("securebank_auditor", frozenset({"SBA_KEV_CVE"})), Slot("bankshield", STUFFING)), 72, "asset", 0.62, ("Patch or shield the exploited component on {entity} today", "Block the attacking addresses at the edge", "Search the asset's logs for signs of exploitation")),
    CorrelationRule("CORR-004", "Exposed identity with a risky sign-in", "An identity seen in a breach has since had a risky sign-in.", (Slot("leakwatch"), Slot("bankshield", min_score=60)), 72, "actor", 0.6, ("Reset the password for {entity} and confirm two-step verification", "Review what {entity} opened after the sign-in")),
    CorrelationRule("CORR-005", "API weakness and unusual transfers on one asset", "Transfers through an API with an access weakness look unusual.", (Slot("api_guardian", frozenset({"AG_BOLA", "AG_BFLA", "AG_AUTH_MISSING", "AG_JWT_ALG_NONE", "AG_JWT_EXPIRED"})), Slot("fraudsense", min_score=70)), 72, "asset", 0.6, ("Fix the API access check on {entity}", "Compare the flagged transfers with API access logs")),
    CorrelationRule("CORR-006", "Two-step verification removed before a transfer", "Account protection was switched off shortly before an unusual transfer.", (Slot("bankshield", frozenset({"BS_MFA_DISABLED"})), Slot("fraudsense", min_score=70)), 24, "actor", 0.64, ("Hold transfers from {entity} and confirm the change with the customer", "Turn two-step verification back on")),
    CorrelationRule("CORR-007", "Exposed identity with an unusual transfer", "An identity seen in a breach also has an unusual transfer.", (Slot("leakwatch"), Slot("fraudsense", min_score=70)), 72, "actor", 0.58, ("Contact the owner of {entity} through a trusted channel", "Rotate credentials for {entity}")),
    CorrelationRule("CORR-008", "Weak API login protection under attack", "Sign-in attacks target an asset whose API lacks login protection.", (Slot("api_guardian", frozenset({"AG_RATE_LIMIT", "AG_AUTH_MISSING", "AG_JWT_ALG_NONE", "AG_JWT_EXPIRED"})), Slot("bankshield", STUFFING)), 48, "asset", 0.6, ("Add rate limits to the sign-in API on {entity}", "Block the attacking addresses at the edge")),
    CorrelationRule("CORR-009", "Weak software and weak API on one asset", "The same asset group has serious software and API weaknesses.", (Slot("securebank_auditor", min_score=65), Slot("api_guardian", min_score=65)), 72, "asset", 0.5, ("Plan one fix window for {entity} that covers both findings",)),
    CorrelationRule("CORR-010", "Fraud, sign-in and software signals converge", "Three different engines raise serious signals on one asset group.", (Slot("fraudsense", min_score=70), Slot("bankshield", min_score=60), Slot("securebank_auditor", min_score=65)), 72, "asset", 0.56, ("Treat {entity} as a priority and assign one lead", "Limit access to the asset while the signals are reviewed")),
)  # fmt: skip
BY_CODE = {r.code: r for r in RULES}
SYNERGY = 0.09
THRESHOLD = 0.75
