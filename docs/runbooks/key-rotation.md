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
| Encryption keys (KMS) | AWS rotates them each year. Old data stays readable. Never delete a key: everything it encrypted is lost |
| A customer's ingestion or agent key | The customer revokes it and makes a new one in the web app. Works at once |
| RDS master login | RDS rotates it |

Leaked sign-in key (`jwt`): do steps 1 to 3 without waiting for a quiet hour. Tokens signed with the old key stop working when the last old task has stopped.
