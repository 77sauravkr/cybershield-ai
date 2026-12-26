"""Deploys one image tag to an ECS environment: migrate first, then roll every service out and wait for a healthy result.

  python scripts/deploy_ecs.py cybershield-staging <image-tag>              migrate and deploy
  python scripts/deploy_ecs.py cybershield-production <image-tag> --skip-migrate   roll back to an earlier tag

The API and web app deploy blue/green: ECS starts the new version beside the old one, moves the traffic, watches for ten
minutes and moves it back on its own if tasks fail or more than 1% of requests end in server errors. Needs boto3 and AWS
credentials that may assume the environment's deploy role. Exits with an error unless every service finished on the new tag.
"""

import argparse
import sys
import time
from typing import Any

SERVICES = ("worker-ingest", "worker-ml", "worker-scanner", "beat", "api", "frontend")  # workers first: the old API can still talk to them
KEEP = (
    "family", "taskRoleArn", "executionRoleArn", "networkMode", "containerDefinitions", "volumes", "placementConstraints", "requiresCompatibilities", "cpu", "memory",
    "runtimePlatform", "ephemeralStorage", "proxyConfiguration", "pidMode", "ipcMode",
)  # fmt: skip


class DeployError(Exception):
    pass


def new_revision(ecs: Any, family: str, tag: str) -> str:
    """The newest definition (Terraform may have changed settings) with the application image moved to this tag."""
    current = ecs.describe_task_definition(taskDefinition=family)["taskDefinition"]
    wanted = {k: current[k] for k in KEEP if current.get(k)}
    app = next(c for c in wanted["containerDefinitions"] if c["name"] == "app")
    app["image"] = f"{app['image'].rsplit(':', 1)[0]}:{tag}"
    return ecs.register_task_definition(**wanted)["taskDefinition"]["taskDefinitionArn"]


def migrate(ecs: Any, cluster: str, revision: str, wait: float, limit: float) -> None:
    network = ecs.describe_services(cluster=cluster, services=["worker-ml"])["services"][0]["networkConfiguration"]
    started = ecs.run_task(cluster=cluster, taskDefinition=revision, launchType="FARGATE", networkConfiguration=network, count=1)
    if started.get("failures") or not started["tasks"]:
        raise DeployError(f"The migration task did not start: {started.get('failures')}")
    arn, end = started["tasks"][0]["taskArn"], time.monotonic() + limit
    while time.monotonic() < end:
        task = ecs.describe_tasks(cluster=cluster, tasks=[arn])["tasks"][0]
        if task["lastStatus"] == "STOPPED":
            code = next(c.get("exitCode") for c in task["containers"] if c["name"] == "app")
            if code != 0:
                raise DeployError(f"The migration failed (exit code {code}): {task.get('stoppedReason')}. Nothing was deployed. Its log stream is migrate/.")
            return
        time.sleep(wait)
    ecs.stop_task(cluster=cluster, task=arn, reason="Migration took too long")
    raise DeployError("The migration took too long and was stopped. Nothing was deployed.")


def wait_for(ecs: Any, cluster: str, wanted: dict[str, str], wait: float, limit: float) -> None:
    """Finished means one deployment left, on our revision, fully running. ECS puts the old revision back when it gives up."""
    left, end = dict(wanted), time.monotonic() + limit
    while left and time.monotonic() < end:
        for service in ecs.describe_services(cluster=cluster, services=list(left))["services"]:
            name, primary = service["serviceName"], next(d for d in service["deployments"] if d["status"] == "PRIMARY")
            if primary.get("rolloutState") == "FAILED" or primary["taskDefinition"] != left[name]:
                raise DeployError(f"{name} did not become healthy and ECS restored the previous version: {primary.get('rolloutStateReason', '')}")
            if primary.get("rolloutState") == "COMPLETED" and len(service["deployments"]) == 1 and service["runningCount"] == service["desiredCount"]:
                print(f"  {name}: running {service['runningCount']} task(s)")
                del left[name]
        time.sleep(wait)
    if left:
        raise DeployError(f"Still not finished: {', '.join(left)}")


def deploy(ecs: Any, cluster: str, tag: str, with_migration: bool = True, wait: float = 10, limit: float = 2400) -> None:
    # Definitions are registered before anything starts, so a missing permission or family stops the deploy early.
    revisions = {name: new_revision(ecs, f"{cluster}-{name}", tag) for name in SERVICES}
    if with_migration:
        print("Running database migrations")
        migrate(ecs, cluster, new_revision(ecs, f"{cluster}-migrate", tag), wait, 900)
    print(f"Deploying {tag} to {cluster}")
    for name, revision in revisions.items():
        ecs.update_service(cluster=cluster, service=name, taskDefinition=revision)
    wait_for(ecs, cluster, revisions, wait, limit)


def main() -> int:
    parser = argparse.ArgumentParser(description="Deploy one image tag to ECS.")
    parser.add_argument("cluster")
    parser.add_argument("tag")
    parser.add_argument("--skip-migrate", action="store_true")
    args = parser.parse_args()
    import boto3

    try:
        deploy(boto3.client("ecs"), args.cluster, args.tag, not args.skip_migrate)
    except DeployError as exc:
        print(f"Deploy failed: {exc}", file=sys.stderr)
        return 1
    print("Deploy finished")
    return 0


if __name__ == "__main__":
    sys.exit(main())
