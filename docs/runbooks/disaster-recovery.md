# Disaster recovery

Targets: lose at most 15 minutes of data, be back within 60 minutes. RDS keeps 35 days of continuous backups in Mumbai, across zones.

| What failed | What happens |
|---|---|
| One zone | Database, Redis and tasks move to the other zone alone, in a few minutes |
| Data deleted or damaged | Restore to a moment before it, below |
| The whole region | Not covered while backups stay in India only. Set `backup_copy_region` after counsel agrees |

## Restore

1. Stop the services that write: set `api`, `worker-ingest`, `worker-ml`, `worker-scanner` and `beat` to zero tasks. Customers' systems retry by themselves.
2. Restore to a new instance: `aws rds restore-db-instance-to-point-in-time --source-db-instance-identifier OLD --target-db-instance-identifier NEW --restore-time 2026-12-26T10:00:00Z`, with the same subnet group, security group and parameter group, Multi-AZ on.
3. Check it: run the `migrate` task with `RESTORED_HOST=<new address>` and the command `python -m app.cli verify-restore`. It checks audit chains, isolation between organisations and partitions.
4. Rename the old instance, then give the new one the old name. The address stays the same, so no setting changes. Terraform still follows the old instance: `terraform state rm module.platform.module.database.aws_db_instance.this`, then `terraform import` the same address with the new instance's name. `terraform plan` must then show no replacement of the database.
5. Start the services, run `scripts/smoke.sh`, tell customers which minutes are missing.

Evidence files are in S3 with versions and a lock, and are not affected by a database restore. Redis holds only events in transit and short-lived data.

## Practise every quarter

`python scripts/rds_pitr_drill.py cybershield-staging` restores a copy, checks it, deletes it and prints both times. `scripts/dr_drill.sh` does the same on a laptop with Docker.

| Date | Where | Data lost | Time to restore | By |
|---|---|---|---|---|
| 2026-12-26 | Local containers, small synthetic data | None | 1.6 s | Build machine |
