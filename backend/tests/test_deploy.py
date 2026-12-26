"""The deploy and restore-drill scripts against a stand-in for ECS."""

import importlib.util
from pathlib import Path

import pytest


def load(name):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).parents[2] / "scripts" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


script = load("deploy_ecs")


@pytest.fixture(scope="session", autouse=True)
def database():
    """These tests need no database."""


class FakeEcs:
    def __init__(self, exit_code=0, broken=None):
        self.exit_code, self.broken, self.live, self.log = exit_code, broken, {}, []

    def describe_task_definition(self, taskDefinition):
        return {"taskDefinition": {"family": taskDefinition, "revision": 4, "status": "ACTIVE", "cpu": "256", "containerDefinitions": [{"name": "app", "image": "1.dkr.ecr/x/backend:old"}, {"name": "log-router", "image": "fluent:1"}]}}

    def register_task_definition(self, **kw):
        assert "revision" not in kw and "status" not in kw  # read-only fields are not sent back
        images = [c["image"] for c in kw["containerDefinitions"]]
        assert images == ["1.dkr.ecr/x/backend:new", "fluent:1"]
        return {"taskDefinition": {"taskDefinitionArn": f"{kw['family']}:5"}}

    def run_task(self, **kw):
        self.log.append("migrate")
        return {"tasks": [{"taskArn": "t"}]}

    def describe_tasks(self, **_):
        return {"tasks": [{"lastStatus": "STOPPED", "containers": [{"name": "log-router", "exitCode": 0}, {"name": "app", "exitCode": self.exit_code}]}]}

    def update_service(self, cluster, service, taskDefinition):
        self.log.append(service)
        self.live[service] = f"{cluster}-{service}:4" if service == self.broken else taskDefinition

    def describe_services(self, cluster, services):
        return {"services": [{"serviceName": n, "networkConfiguration": {}, "runningCount": 2, "desiredCount": 2, "deployments": [{"status": "PRIMARY", "taskDefinition": self.live.get(n), "rolloutState": "COMPLETED"}]} for n in services]}


def test_migrates_before_any_service_changes():
    ecs = FakeEcs()
    script.deploy(ecs, "cybershield-staging", "new", wait=0)
    assert ecs.log == ["migrate", *script.SERVICES]


def test_failed_migration_deploys_nothing():
    ecs = FakeEcs(exit_code=1)
    with pytest.raises(script.DeployError, match="Nothing was deployed"):
        script.deploy(ecs, "c", "new", wait=0)
    assert ecs.log == ["migrate"]


def test_automatic_rollback_is_reported_as_failure():
    with pytest.raises(script.DeployError, match="api did not become healthy"):
        script.deploy(FakeEcs(broken="api"), "c", "new", with_migration=False, wait=0)


@pytest.mark.parametrize("exit_code", [0, 1])
def test_restore_drill_never_touches_or_deletes_the_live_database(exit_code):
    from datetime import UTC, datetime, timedelta

    calls = []

    class FakeRds:
        def describe_db_instances(self, DBInstanceIdentifier):
            return {"DBInstances": [{"LatestRestorableTime": datetime.now(UTC) - timedelta(minutes=4), "DBSubnetGroup": {"DBSubnetGroupName": "s"}, "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg"}], "DBParameterGroups": [{"DBParameterGroupName": "p"}], "DBInstanceStatus": "available", "Endpoint": {"Address": "copy.host"}}]}

        def restore_db_instance_to_point_in_time(self, **kw):
            calls.append(("restore", kw["TargetDBInstanceIdentifier"]))

        def delete_db_instance(self, **kw):
            calls.append(("delete", kw["DBInstanceIdentifier"]))

    assert load("rds_pitr_drill").drill(FakeRds(), FakeEcs(exit_code), "live", 10, keep=False, wait=0) is (exit_code == 0)
    assert [c[0] for c in calls] == ["restore", "delete"] and calls[0][1] == calls[1][1] != "live"
