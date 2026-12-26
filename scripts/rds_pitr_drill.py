"""Quarterly restore drill on AWS: restore the database to a moment into a separate instance, check it, delete it.

  python scripts/rds_pitr_drill.py cybershield-staging [--minutes-ago 10] [--keep]

Costs money while the copy runs (usually under an hour). The live database is only read by AWS's own backup. The checks run
inside the network as a one-off ECS task: audit chains, tenant isolation and partitions. Prints the recovery time and point.
"""

import argparse
import sys
import time
from datetime import UTC, datetime, timedelta
from typing import Any


def drill(rds: Any, ecs: Any, name: str, minutes_ago: int, keep: bool, wait: float = 30) -> bool:
    live = rds.describe_db_instances(DBInstanceIdentifier=name)["DBInstances"][0]
    newest = live["LatestRestorableTime"]
    moment = min(newest, datetime.now(UTC) - timedelta(minutes=minutes_ago))
    copy = f"{name}-drill-{datetime.now(UTC):%Y%m%d%H%M}"
    print(f"Latest restorable point is {(datetime.now(UTC) - newest).total_seconds() / 60:.0f} minutes old (target: 15 or less)")
    print(f"Restoring {name} as of {moment:%Y-%m-%d %H:%M:%S} UTC into {copy}")
    started = time.monotonic()
    rds.restore_db_instance_to_point_in_time(
        SourceDBInstanceIdentifier=name, TargetDBInstanceIdentifier=copy, RestoreTime=moment, DBSubnetGroupName=live["DBSubnetGroup"]["DBSubnetGroupName"],
        VpcSecurityGroupIds=[g["VpcSecurityGroupId"] for g in live["VpcSecurityGroups"]], DBParameterGroupName=live["DBParameterGroups"][0]["DBParameterGroupName"],
        PubliclyAccessible=False, MultiAZ=False, DeletionProtection=False, CopyTagsToSnapshot=False, Tags=[{"Key": "Purpose", "Value": "restore-drill"}],
    )  # fmt: skip
    try:
        while (found := rds.describe_db_instances(DBInstanceIdentifier=copy)["DBInstances"][0])["DBInstanceStatus"] != "available":
            time.sleep(wait)
        network = ecs.describe_services(cluster=name, services=["worker-ml"])["services"][0]["networkConfiguration"]
        task = ecs.run_task(
            cluster=name, taskDefinition=f"{name}-migrate", launchType="FARGATE", networkConfiguration=network, count=1,
            overrides={"containerOverrides": [{"name": "app", "command": ["python", "-m", "app.cli", "verify-restore"], "environment": [{"name": "RESTORED_HOST", "value": found["Endpoint"]["Address"]}]}]},
        )["tasks"][0]["taskArn"]  # fmt: skip
        while (state := ecs.describe_tasks(cluster=name, tasks=[task])["tasks"][0])["lastStatus"] != "STOPPED":
            time.sleep(wait)
        good = next(c.get("exitCode") for c in state["containers"] if c["name"] == "app") == 0
        print(f"Usable after {(time.monotonic() - started) / 60:.0f} minutes (target: 60 or less). Checks {'passed' if good else 'FAILED: see log stream migrate/'}")
        return good
    finally:
        if keep:
            print(f"Kept {copy}. Delete it yourself when finished.")
        else:
            rds.delete_db_instance(DBInstanceIdentifier=copy, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
            print(f"Deleting {copy}")


if __name__ == "__main__":
    import boto3

    parser = argparse.ArgumentParser(description="Restore drill on RDS.")
    parser.add_argument("name")
    parser.add_argument("--minutes-ago", type=int, default=10)
    parser.add_argument("--keep", action="store_true")
    a = parser.parse_args()
    sys.exit(0 if drill(boto3.client("rds"), boto3.client("ecs"), a.name, a.minutes_ago, a.keep) else 1)
