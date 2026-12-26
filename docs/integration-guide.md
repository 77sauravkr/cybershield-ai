# Connect your systems

Base address: `https://<your address>/api/v1`. Make an API key under Org Settings, Ingestion keys. It is shown once, works only for its organisation, and carries
only the scopes you pick: `bankshield:ingest`, `fraudsense:ingest`, `auditor:scan`, `auditor:read`.

## Send sign-in events (BankShield)

```bash
curl -X POST "$BASE/bankshield/events" -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{
  "events": [{
    "external_event_id": "login-000123",
    "event_type": "login_failed",
    "actor_ref": "usr_8f2c",
    "source_ip": "203.0.113.7",
    "user_agent": "Mozilla/5.0",
    "mfa_used": false,
    "occurred_at": "2026-12-26T10:15:00+05:30"
  }]}'
```

- The answer is `202`: the events are stored and will be scored within seconds.
- `external_event_id` makes a repeat harmless, so retry the same batch after a timeout.
- `actor_ref` must be a pseudonym from your side, not an email address or customer number.
- Events with a password, PIN, CVV or card number are refused with `422`. Remove them at your side first.
- Types: `login_success`, `login_failed`, `session_created`, `session_activity`, `logout`, `mfa_enabled`, `mfa_disabled`, `profile_changed`, `password_changed`.
- `429` means your plan's rate is reached. Wait for the number of seconds in `Retry-After`.

## Send transactions (FraudSense AI)

```bash
curl -X POST "$BASE/fraudsense/transactions" -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{
  "is_synthetic": false,
  "transactions": [{
    "external_tx_ref": "tx-99812", "account_pseudonym": "acct_71b", "beneficiary_pseudonym": "ben_04c",
    "amount": 48500, "currency": "INR", "channel": "upi", "beneficiary_age_hours": 2,
    "occurred_at": "2026-12-26T10:16:00+05:30"
  }]}'
```

Use the same pseudonym for a person in both engines if you want sign-in risk to count towards payment risk. A score is advice for an analyst; the platform never blocks a payment.

## Prove a domain is yours

LeakWatch, Add domain. Publish the shown TXT record, or put the shown file on the site, then choose Verify. Until then LeakWatch and API Guardian refuse to touch it.

## Receive alerts (signed webhook)

Integrations, Signed webhook. Every call carries `X-CyberShield-Timestamp` and `X-CyberShield-Signature`. Check both before you trust the body:

```python
import hashlib, hmac, time

def genuine(secret: str, timestamp: str, signature: str, body: bytes) -> bool:
    expected = "sha256=" + hmac.new(secret.encode(), timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature) and abs(time.time() - int(timestamp)) < 300
```

Slack, Microsoft Teams, PagerDuty and Splunk are ready-made on the same page. Addresses inside private networks are refused.

## Single sign-on

Org Settings, Single sign-on. For OpenID Connect give the issuer, client id and secret, and register the shown callback address. For SAML 2.0 upload the
shown metadata address to your identity provider and paste back its sign-in address and certificate. Assertions must be signed.

## AWS Security Hub and GuardDuty

Integrations, AWS. The page shows an external id. Create a read-only role in your account that trusts our account with exactly that external id, then paste the role's ARN. No access keys are used.

## Scan a private network

See [the agent's page](../agent/README.md).
