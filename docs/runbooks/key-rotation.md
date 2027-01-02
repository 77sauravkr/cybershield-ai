# Rotate keys and passwords

Every 90 days, and at once when a key may have leaked.

## Database, Redis and sign-in keys

Choose a quiet hour: new database connections fail for a few minutes between steps 1 and 3.

1. Raise `secret_version` by one and run `terraform apply`. New values go to Secrets Manager.
2. Run the `db-setup` task ([how](first-deploy.md)). It sets the new database passwords.
3. Restart all services: `aws ecs update-service --cluster NAME --service SERVICE --force-new-deployment` for `api`, `worker-ingest`, `worker-ml`, `worker-scanner`, `beat`.
4. Run `scripts/smoke.sh`.

Signed-in people notice nothing: the browser swaps its short access token by itself. Redis accepts the old and new password during the change.

## Others

| Key | How |
|---|---|
| SES, NVD, HIBP, AbuseIPDB, language model | Change it at the provider, then in the `integrations` secret, then restart the services |
| Encryption keys (KMS) | AWS rotates them each year. Old data stays readable. Never delete a key: everything it encrypted is lost. To move to a **different** key, see below |
| A customer's ingestion or agent key | The customer revokes it and makes a new one in the web app. Works at once |
| A customer's signing secret | Org Settings, Ingestion keys, Change, Replace signing secret. The old one stops at once |
| RDS master login | RDS rotates it |

Leaked sign-in key (`jwt`): do steps 1 to 3 without waiting for a quiet hour. Tokens signed with the old key stop working when the last old task has stopped.

## When a customer uses their own key

Owners can set an AWS KMS key under Org Settings, Security. It protects their connector passwords and signing secrets. Two permissions are needed: the customer's key policy must allow our
task role `kms:GenerateDataKey` and `kms:Decrypt`, and our task role must be allowed to use that key ARN. Terraform does not add the second one yet; add it for each such customer.

- **The customer switched the key off:** requests answer `409 ENCRYPTION_KEY_UNAVAILABLE`, and their connectors stop. That is intended. Nothing is lost; it works again when the key is on.
- **The customer wants to leave their key:** the owner empties the field while the key is still on. A deleted key cannot be undone, and its secrets must be entered again.
- `rewrap-secrets` leaves these secrets on the customer's key.

Tested with a stand-in for KMS, not on AWS.

## Move stored secrets to a new master key

Authenticator secrets, connector passwords, single sign-on secrets and signing secrets are each encrypted with their own data key, and that data key is wrapped by the master key.
`rewrap-secrets` wraps them again with the current master key. People and systems notice nothing.

It needs the owner login (`DATABASE_MIGRATION_URL`), because it must reach every organisation. It prints counts and row ids, never a secret. Stopping it halfway is harmless: run it again.

**First take a database backup.** Then, with a local key file (Docker Compose, own servers):

1. Make the new key: `python -c "import base64,os;print(base64.b64encode(os.urandom(32)).decode(),end='')" > master-2.key && chmod 600 master-2.key`. Put it next to the old one.
2. Set `LOCAL_MASTER_KEY_READ_PATHS` to the **new** file and restart every service. Now all of them can read both keys and still write with the old one.
3. Swap: `LOCAL_MASTER_KEY_PATH` is the new file, `LOCAL_MASTER_KEY_READ_PATHS` the old one. Restart every service.
4. `python -m app.cli rewrap-secrets` counts what is left (`old`). `python -m app.cli rewrap-secrets apply` moves it.
5. Run `python -m app.cli rewrap-secrets` again. Continue only if it says `'valid': True`. Under `unreadable` it names rows whose key is missing here.
6. Wait two hours, so that short-lived scan tokens are gone. Empty `LOCAL_MASTER_KEY_READ_PATHS` and restart.

**Keep the old key file offline until the last backup made before step 4 has expired.** Without it those backups cannot be read.

To go back before step 6: swap the two settings again, restart, and run `apply` once more.

On AWS: give the task role `kms:Decrypt` on the old key next to its rights on the new one, set `KMS_ENVELOPE_KEY_ID` to the new key's ARN (an ARN, not an alias), deploy, then
do steps 4 and 5 in the `db-setup` task. Disable the old key only after that, and do not delete it while old backups exist. This has been tested with local keys, not on AWS.
