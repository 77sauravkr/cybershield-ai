# Security incident on the platform itself

For incidents at a customer, use the Incidents page of the product.

**Clock:** CERT-In asks for a report within **6 hours** of noticing a reportable incident. Write down the time you noticed. Counsel decides whether and what to report; call them early. Fill in names before launch:

| Role | Name and phone |
|---|---|
| Incident lead | |
| Legal counsel | |
| Data protection contact | |
| CERT-In: incident@cert-in.org.in (check that it is still current) | |

1. **Contain.** Suspected account: Platform Admin or Users, suspend; every session ends at once. Suspected customer key: revoke. Suspected platform secret: [rotate](key-rotation.md). Suspected release: [roll back](rollback.md).
2. **Keep the evidence.** Do not delete tasks, logs or data. Take a manual RDS snapshot. Application logs are kept for 400 days, load balancer logs in the access-logs bucket.
3. **Check that the audit trail was not changed:** `python -m app.cli verify-audit`. It names the first broken entry, if any.
4. **Find out what was touched.** Search the logs by `organization_id`, `user_id` and `correlation_id`. The audit log shows who read and exported what.
5. **Tell the customers affected.** They are responsible to their own customers and to the regulator, and need facts and times quickly.
6. **Within a week,** write what happened, why it was possible and what will change. No blame.
