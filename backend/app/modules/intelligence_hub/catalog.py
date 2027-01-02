"""Declarative correlation rules. A rule names the signals that must meet; it never states that a breach happened."""

from dataclasses import dataclass

ANY: frozenset[str] = frozenset()
STUFFING = frozenset({"BS_CREDENTIAL_STUFFING_IP", "BS_BRUTE_FORCE_ACCOUNT", "BS_SUCCESS_AFTER_BURST", "BS_DEVICE_FANOUT", "BS_EDGE_BOT_FLOOD"})

APPROVALS = frozenset({"BS_MC_SAME_PERSON", "BS_MC_SAME_DEVICE", "BS_MC_OTP_BYPASSED", "BS_MC_NO_OTP", "BS_MC_DORMANT_PAYOUT", "BS_MC_CHANGE_BEFORE_PAYOUT"})

STEERED = frozenset({"BS_REMOTE_ACCESS", "BS_SCREEN_OVERLAY", "BS_PASTED_WHILE_STEERED", "BS_AUTOMATED_CLIENT", "BS_SCREEN_SHARED"})


@dataclass(frozen=True)
class Slot:
    engine: str
    rules: frozenset[str] = ANY  # empty means any rule of that engine
    min_score: float = 40
    skip: frozenset[str] = ANY

    def fits(self, engine: str, rule: str, score: float) -> bool:
        return engine == self.engine and score >= self.min_score and (not self.rules or rule in self.rules) and rule not in self.skip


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


# A broken payment approval is not a risky sign-in, although BankShield reports both.
SIGN_IN = Slot("bankshield", min_score=60, skip=APPROVALS | STEERED | {"BS_MC_BULK_BENEFICIARIES", "BS_EDGE_BOT_FLOOD"})

RULES = (
    CorrelationRule("CORR-001", "Credential exposure, unusual sign-in and exposed API", "An exposed identity, a risky sign-in and a weak API meet on one asset group.", (Slot("leakwatch"), SIGN_IN, Slot("api_guardian")), 24, "asset", 0.62, ("Revoke active sessions and rotate credentials for {entity}", "Limit access to the affected API and fix the listed weakness", "Review FraudSense transactions for linked accounts over the last 24 hours")),
    CorrelationRule("CORR-002", "Risky sign-in followed by an unusual transfer", "The same account had a risky sign-in and an unusual transfer within hours.", (SIGN_IN, Slot("fraudsense", min_score=70)), 6, "actor", 0.62, ("Hold further transfers from {entity} while the customer is contacted", "End active sessions for {entity} and require two-step verification", "Check the beneficiary for payments from other accounts")),
    CorrelationRule("CORR-003", "Exploited vulnerability and sign-in spike on one asset", "An internet-facing asset with a known exploited vulnerability is also seeing sign-in attacks.", (Slot("securebank_auditor", frozenset({"SBA_KEV_CVE"})), Slot("bankshield", STUFFING)), 72, "asset", 0.62, ("Patch or shield the exploited component on {entity} today", "Block the attacking addresses at the edge", "Search the asset's logs for signs of exploitation")),
    CorrelationRule("CORR-004", "Exposed identity with a risky sign-in", "An identity seen in a breach has since had a risky sign-in.", (Slot("leakwatch"), SIGN_IN), 72, "actor", 0.6, ("Reset the password for {entity} and confirm two-step verification", "Review what {entity} opened after the sign-in")),
    CorrelationRule("CORR-005", "API weakness and unusual transfers on one asset", "Transfers through an API with an access weakness look unusual.", (Slot("api_guardian", frozenset({"AG_BOLA", "AG_RUNTIME_BOLA", "AG_BFLA", "AG_AUTH_MISSING", "AG_JWT_ALG_NONE", "AG_JWT_EXPIRED"})), Slot("fraudsense", min_score=70)), 72, "asset", 0.6, ("Fix the API access check on {entity}", "Compare the flagged transfers with API access logs")),
    CorrelationRule("CORR-006", "Two-step verification removed before a transfer", "Account protection was switched off shortly before an unusual transfer.", (Slot("bankshield", frozenset({"BS_MFA_DISABLED"})), Slot("fraudsense", min_score=70)), 24, "actor", 0.64, ("Hold transfers from {entity} and confirm the change with the customer", "Turn two-step verification back on")),
    CorrelationRule("CORR-007", "Exposed identity with an unusual transfer", "An identity seen in a breach also has an unusual transfer.", (Slot("leakwatch"), Slot("fraudsense", min_score=70)), 72, "actor", 0.58, ("Contact the owner of {entity} through a trusted channel", "Rotate credentials for {entity}")),
    CorrelationRule("CORR-008", "Weak API login protection under attack", "Sign-in attacks target an asset whose API lacks login protection.", (Slot("api_guardian", frozenset({"AG_RATE_LIMIT", "AG_AUTH_MISSING", "AG_JWT_ALG_NONE", "AG_JWT_EXPIRED"})), Slot("bankshield", STUFFING)), 48, "asset", 0.6, ("Add rate limits to the sign-in API on {entity}", "Block the attacking addresses at the edge")),
    CorrelationRule("CORR-009", "Weak software and weak API on one asset", "The same asset group has serious software and API weaknesses.", (Slot("securebank_auditor", min_score=65), Slot("api_guardian", min_score=65)), 72, "asset", 0.5, ("Plan one fix window for {entity} that covers both findings",)),
    CorrelationRule("CORR-010", "Fraud, sign-in and software signals converge", "Three different engines raise serious signals on one asset group.", (Slot("fraudsense", min_score=70), SIGN_IN, Slot("securebank_auditor", min_score=65)), 72, "asset", 0.56, ("Treat {entity} as a priority and assign one lead", "Limit access to the asset while the signals are reviewed")),
    CorrelationRule("CORR-011", "Broken payment approval with an unusual transfer", "A corporate payment skipped its usual checks, and the same account has an unusual or held transfer.", (Slot("bankshield", APPROVALS, 60), Slot("fraudsense", min_score=70)), 24, "actor", 0.64, ("Hold all payouts from {entity} until the bank has called the company back on a known number", "End the sessions of both people involved and check their devices", "Compare the payout file with the one the company meant to send")),
    CorrelationRule("CORR-012", "Corporate payment approval was bypassed", "The second person or the one-time code was missing for a corporate payment.", (Slot("bankshield", APPROVALS, 85),), 24, "actor", 0.68, ("Confirm the payment with the company on a known number before it leaves", "Check who used the maker's and the checker's accounts, and from where")),
    CorrelationRule("CORR-013", "Attacked computer, known weakness and unusual transfers", "Endpoint protection raised an alarm on a system that also has a serious software weakness and unusual transfers.", (Slot("intelligence_hub", frozenset({"EDR_RANSOMWARE", "EDR_ALERT"}), 60), Slot("securebank_auditor", min_score=65), Slot("fraudsense", min_score=70)), 72, "asset", 0.6, ("Take {entity} off the network, and keep it running for forensics", "Hold transfers that came through {entity} until they are checked", "Patch the listed weakness before the system goes back")),
    CorrelationRule("CORR-014", "A decoy was used", "Somebody used a key or an address that exists only to be found by an intruder.", (Slot("intelligence_hub", frozenset({"DECEPTION_TRIGGERED"}), 90),), 24, "actor", 0.8, ("Find out who can read the place where {entity} was put", "Look for other activity from the same address in the last 30 days", "Change the real secrets that were kept in the same place")),
    CorrelationRule("CORR-015", "Steered session with an unusual transfer", "The customer's device showed signs of remote control, and the same account has an unusual or held transfer.", (Slot("bankshield", STEERED, 60), Slot("fraudsense", min_score=70)), 6, "actor", 0.64, ("Hold transfers from {entity} and call the customer on the number you have on file", "Ask whether somebody is on the phone with them or asked them to install an app", "End the session and block the new beneficiary")),
)  # fmt: skip
BY_CODE = {r.code: r for r in RULES}
SYNERGY = 0.09
THRESHOLD = 0.75
