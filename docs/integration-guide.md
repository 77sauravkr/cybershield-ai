# Connect your systems

Base address: `https://<your address>/api/v1`. Make an API key under Org Settings, Ingestion keys. It is shown once, works only for its organisation, and carries
only the scopes you pick: `bankshield:ingest`, `fraudsense:ingest`, `auditor:scan`, `auditor:read`.

Every key has an end date: 90 days unless you choose another, 365 at most. Extend it under Change before it ends. In the same place you can limit a key to your
own networks, pin it to a client certificate, or accept signed requests only. All four take effect at once.

| Answer | Meaning |
|---|---|
| `401 INVALID_API_KEY` | The key is wrong or was revoked |
| `401 KEY_EXPIRED` | The end date has passed. Extend the key; its value stays the same |
| `403 IP_NOT_ALLOWED` | The call came from a network that is not on the key's list |
| `401 CLIENT_CERT_REQUIRED` | The key is pinned to a certificate that did not come with the call |
| `401 SIGNATURE_...` | See [Sign your requests](#sign-your-requests) |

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

A score is advice for an analyst. To get an answer **before** a payment leaves, use the next call.

## Check a payment before you release it

```bash
curl -X POST "$BASE/fraudsense/evaluate-sync" -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{
  "external_tx_ref": "pay-99812", "account_pseudonym": "acct_71b", "beneficiary_pseudonym": "ben_04c",
  "amount": 48500, "currency": "INR", "channel": "imps_api", "occurred_at": "2027-01-02T10:16:00+05:30"
}'
```

| `decision` | What your gateway does |
|---|---|
| `ALLOW` | Release the payment |
| `STEP_UP_MFA` | Ask the customer for a second factor, then send the **same** request with `"step_up_completed": true` |
| `HOLD_FOR_REVIEW` | Keep the payment. A person decides in FraudSense AI, Payment checks. Ask `GET /fraudsense/decisions/by-ref/pay-99812` for the outcome: `decision` becomes `ALLOW` once it is released |

- Made to answer within 50 ms, measured in our API. Your network time comes on top, so wait 150 ms at most.
- **Decide what your gateway does when no answer comes at all** (timeout, `5xx`). We suggest the same rule as ours: ask for a second step from INR 50,000 on and let smaller payments go.
- `"degraded": true` means that the full check did not finish in time and your organisation's rule for that case was used.
- The same reference with the same payment gets the same answer. With another amount or account the answer is `409`.
- Limits, the waiting time for new beneficiaries and the rule for slow checks are under Org Settings, Payment checks.
- Go on sending settled payments to `/fraudsense/transactions`. They are what the check knows about an account.
- A hold is a pause for a person. It never states that a payment is fraud.

## Send corporate approval steps

Who made a payment, who approved it, and whether the one-time code was used. Scope `bankshield:ingest`, up to 500 steps in one request.

```bash
curl -X POST "$BASE/bankshield/workflow-events" -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{
  "events": [{
    "external_event_id": "wf-1", "step_type": "checker_approved", "tx_ref": "pay-99812", "actor_ref": "corp_checker_2", "account_ref": "corp_4410",
    "device_fingerprint_hash": "<sha-256>", "source_ip": "203.0.113.7", "amount": 1850000, "currency": "INR", "occurred_at": "2027-01-02T10:15:00+05:30"
  }]}'
```

Steps: `maker_created`, `checker_approved`, `otp_challenge_passed`, `otp_challenge_bypassed`, `beneficiary_bulk_added`, `limit_modified` (the last two with `item_count` or `amount`).
Use the same `tx_ref` as `external_tx_ref` in the payment check: a payment whose approval was broken is then put on hold. "No one-time code" is only reported
if you send `otp_challenge_passed` steps, because otherwise we cannot know.

## Send signs that somebody steers your customer

In many scams the customer signs in themselves while a caller watches or controls the phone. Scope `bankshield:ingest`:

```bash
curl -X POST "$BASE/bankshield/client-signals" -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{
  "events": [{"actor_ref": "acct_8f2c", "remote_access_active": true, "account_number_pasted": true, "occurred_at": "2027-01-02T10:15:00+05:30"}]}'
```

Use the same pseudonym as `account_pseudonym` in the payment check: for 30 minutes a payment of a steered account is put on hold. You can also add `"client_signals": {...}` to a
sign-in event or to the payment check itself.

| Field | Who can know it |
|---|---|
| `remote_access_active`, `screen_share_active`, `accessibility_overlay` | Only your mobile app |
| `account_number_pasted`, `automation_detected`, `typing_cadence_var` | Your app or your web page. [`sdk/web/client-signals.js`](../sdk/web/client-signals.js) measures them |

Never send what was typed or pasted: such fields are refused with `422`. Send the signals through your own server, because an ingestion key does not belong in a web page or an app.
Tell your customers about it in your privacy notice; your counsel should check the wording.

## Give a vendor its own key

Make one key for each partner and choose it on the Vendors page. Its calls and payouts are then counted by the hour. Over its limit, or outside its working hours, its payments
go on hold for 60 minutes. Cutting a vendor off needs two people. Connect a containment webhook under Integrations, and your gateway gets
`{"type": "containment_action", "action": "suspend_vendor_channel", "vendor": "..."}`; the vendor's key is revoked in any case.

## Send your gateway's traffic metadata

Finds APIs that nobody wrote down, retired ones that still answer, and callers who walk through other people's ids. Scope `api_guardian:ingest`, up to 1,000 calls in one request.

```bash
curl -X POST "$BASE/api-guardian/runtime-events" -H "X-API-Key: $KEY" -H "Content-Type: application/json" -d '{
  "events": [{"method": "GET", "path": "/v1/accounts/88123", "status": 200, "host": "api.bank.example", "actor_ref": "usr_8f2c", "occurred_at": "2027-01-02T10:15:00+05:30"}]}'
```

Send no headers and no bodies. Query strings are cut off, and ids are taken out of the path before anything is stored. NGINX: write these fields with `log_format ... escape=json`
and forward them with your log shipper. Kong: the HTTP Log plugin. AWS API Gateway: access logs in JSON. Each needs a small mapping to the field names above.

## Forward alerts from other security tools

Scope `integrations:ingest`. Send the records as the tool writes them, up to 500 in one request: `{"source": "...", "events": [...]}` to `/integrations/waf-edr-cloud/ingest`.

| `source` | Record | Raises an alert for |
|---|---|---|
| `cloudflare_waf` | Logpush firewall events | 200 blocked requests to one host, or 100 from one address, in 5 minutes |
| `aws_waf` | WAF logs | The same |
| `entra_id` | Graph `directoryAudits` | New role members, consent, weaker sign-in rules, federation changes |
| `defender_cloud` | Defender for Cloud continuous export | Every alert |
| `gcp_scc` | Security Command Center notification | Every active finding |
| `aws_cloudtrail` | CloudTrail events | Changes of rights, logging or keys, and anything by the root user |
| `crowdstrike` | Falcon `DetectionSummaryEvent` | Every detection |
| `defender_endpoint` | Defender for Endpoint alert | Every alert |
| `wazuh` | Wazuh alert | Level 7 and above |
| `pam` | `{"id", "at", "actor", "action", "database", "rows", "approved"}` | 10,000 rows or more, and drop, grant or disable_audit |

Name the computer or system like the asset in our inventory, and the alert is linked to it. A batch with one wrong record is refused as a whole and names it. These mappings were
written from the vendors' documented formats and tested with sample records. **They have not yet been tried with a live account of each vendor.**

## Use your own lists of bad addresses

Integrations, Incoming alerts and lists: upload a STIX 2.1 file, or connect a TAXII 2.1 collection under Services (MISP can serve both). Only your organisation uses them.
Simple "this or that" patterns are read. Patterns that combine conditions, private addresses and whole networks are left out, because half of a condition would raise false alarms.

## Let two people act in your own tools

Integrations, Services: Okta, Microsoft Entra ID, Cloudflare and AWS WAF. Nothing happens without a request by one person and an approval by another.

| Tool | Rights it needs |
|---|---|
| Okta | An API token of an administrator who may end sessions, suspend people and expire passwords |
| Entra ID | An app registration with `User.RevokeSessions.All` and `User.EnableDisableAccount.All` |
| Cloudflare | A token with Account Firewall Access Rules: Edit |
| AWS WAF | A role that trusts our account with the shown External ID, with `wafv2:GetIPSet` and `wafv2:UpdateIPSet` on one IP set |

## Sign your requests

Recommended for banks. A signature stops a captured request from being changed or sent again. Org Settings, Ingestion keys, Change, Create signing secret. First send
signatures, which are checked as soon as they are present; when all your systems do, turn on "Accept signed requests only".

```python
import hashlib, hmac, secrets, time

def signed_headers(secret: str, method: str, target: str, body: bytes) -> dict[str, str]:
    """`target` is the path with its query string, for example /api/v1/bankshield/events"""
    stamp, nonce = str(int(time.time())), secrets.token_urlsafe(24)
    message = "\n".join(("v1", method.upper(), target, stamp, nonce, hashlib.sha256(body).hexdigest()))
    signature = hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()
    return {"X-CyberShield-Timestamp": stamp, "X-CyberShield-Nonce": nonce, "X-CyberShield-Signature": "sha256=" + signature}
```

- Sign the exact bytes you send, and send the `X-API-Key` header as well.
- Your clock may be at most 300 seconds off (`SIGNATURE_EXPIRED`).
- Make a new nonce and signature for every attempt, also for a retry. A repeat is refused (`SIGNATURE_REPLAYED`).
- Never send the signing secret itself. Replacing it ends the old one at once.

**Client certificate.** Enter the SHA-256 fingerprint of your certificate on the key. On AWS, with `agent_mtls_enabled = true`, send to port 8443. That port takes events,
transactions and scanner calls only. Like the scanner's certificate, this has not yet run on AWS.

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
