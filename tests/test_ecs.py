import json

import pytest
from conftest import REGION

from aws_audit.checks.ecs import (
    _bad_value_from,
    agent_disconnected,
    no_circuit_breaker,
    single_task_service,
    task_no_cpu_reservation,
    task_secret_ref_malformed,
)
from aws_audit.models import Severity

CLUSTER = f"arn:aws:ecs:{REGION}:123456789012:cluster/web"


class _StubSession:
    """moto always reports agentConnected=True, so feed the ECS calls directly."""

    def __init__(self, instances):
        self.instances = instances
        self.batches = []

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        return _Paginator(operation, self)

    def describe_container_instances(self, cluster, containerInstances):
        self.batches.append(len(containerInstances))
        wanted = set(containerInstances)
        return {
            "containerInstances": [
                ci for ci in self.instances if ci["containerInstanceArn"] in wanted
            ]
        }


class _Paginator:
    def __init__(self, operation, stub):
        self.operation = operation
        self.stub = stub

    def paginate(self, **kwargs):
        if self.operation == "list_clusters":
            return [{"clusterArns": [CLUSTER]}]
        assert kwargs == {"cluster": CLUSTER, "status": "ACTIVE"}
        arns = [ci["containerInstanceArn"] for ci in self.stub.instances]
        return [{"containerInstanceArns": arns}]


def _ci(n, connected, tasks=0):
    return {
        "containerInstanceArn": f"{CLUSTER}/ci-{n}",
        "ec2InstanceId": f"i-{n:04d}",
        "agentConnected": connected,
        "runningTasksCount": tasks,
    }


def test_disconnected_agent_is_flagged():
    stub = _StubSession([_ci(1, True, tasks=3), _ci(2, False, tasks=2)])
    issues = list(agent_disconnected(stub, REGION))
    assert [i.resource for i in issues] == ["ecs/web/i-0002"]
    assert "agent disconnected" in issues[0].message
    assert "2 task(s)" in issues[0].message


def test_describe_is_batched_by_100():
    stub = _StubSession([_ci(n, True) for n in range(250)])
    assert list(agent_disconnected(stub, REGION)) == []
    assert stub.batches == [100, 100, 50]


def test_connected_instances_are_fine(aws):
    ec2 = aws.client("ec2", region_name=REGION)
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="web")
    instance = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1)["Instances"][0]
    ecs.register_container_instance(
        cluster="web",
        instanceIdentityDocument=json.dumps(
            {"instanceId": instance["InstanceId"], "region": REGION}
        ),
    )
    assert list(agent_disconnected(aws, REGION)) == []


def test_no_clusters(aws):
    assert list(agent_disconnected(aws, REGION)) == []


class _ServiceStub:
    """moto drops deploymentCircuitBreaker, so serve describe_services directly."""

    def __init__(self, services):
        self.services = services

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        return self

    def paginate(self, **kwargs):
        if not kwargs:
            return [{"clusterArns": [CLUSTER]}]
        return [{"serviceArns": [s["serviceName"] for s in self.services]}]

    def describe_services(self, cluster, services):
        return {"services": [s for s in self.services if s["serviceName"] in services]}


def _svc(name, breaker=None, controller="ECS", status="ACTIVE"):
    svc = {"serviceName": name, "status": status, "deploymentController": {"type": controller}}
    if breaker is not None:
        svc["deploymentConfiguration"] = {"deploymentCircuitBreaker": breaker}
    return svc


def test_services_without_rollback_are_flagged():
    stub = _ServiceStub(
        [
            _svc("none"),
            _svc("stop-only", {"enable": True, "rollback": False}),
            _svc("good", {"enable": True, "rollback": True}),
            _svc("bluegreen", controller="CODE_DEPLOY"),
            _svc("old", status="DRAINING"),
        ]
    )
    issues = {i.resource: i.message for i in no_circuit_breaker(stub, REGION)}
    assert set(issues) == {"ecs/web/none", "ecs/web/stop-only"}
    assert "circuit breaker is off" in issues["ecs/web/none"]
    assert "does not roll back" in issues["ecs/web/stop-only"]


def test_moto_service_without_breaker(aws):
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="web")
    ecs.register_task_definition(
        family="app", containerDefinitions=[{"name": "app", "image": "nginx", "memory": 128}]
    )
    ecs.create_service(cluster="web", serviceName="api", taskDefinition="app", desiredCount=0)
    assert [i.resource for i in no_circuit_breaker(aws, REGION)] == ["ecs/web/api"]


def test_no_services(aws):
    assert list(no_circuit_breaker(aws, REGION)) == []


def test_single_task_services_are_flagged():
    services = [
        {"serviceName": n, "status": st, "desiredCount": c, "schedulingStrategy": sched}
        for n, c, sched, st in [
            ("api", 1, "REPLICA", "ACTIVE"),
            ("web", 3, "REPLICA", "ACTIVE"),
            ("paused", 0, "REPLICA", "ACTIVE"),
            ("agent", 1, "DAEMON", "ACTIVE"),
            ("old", 1, "REPLICA", "DRAINING"),
        ]
    ]
    issues = [i.resource for i in single_task_service(_ServiceStub(services), REGION)]
    assert issues == ["ecs/web/api"]


def test_moto_single_task_service(aws):
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="web")
    ecs.register_task_definition(
        family="app", containerDefinitions=[{"name": "app", "image": "nginx", "memory": 128}]
    )
    ecs.create_service(cluster="web", serviceName="one", taskDefinition="app", desiredCount=1)
    ecs.create_service(cluster="web", serviceName="two", taskDefinition="app", desiredCount=2)
    assert [i.resource for i in single_task_service(aws, REGION)] == ["ecs/web/one"]


def _task_def(ecs, family, cpu=None, container_cpu=None, compat=None):
    container = {"name": "app", "image": "nginx", "memory": 128}
    if container_cpu is not None:
        container["cpu"] = container_cpu
    kwargs = {"family": family, "containerDefinitions": [container]}
    if cpu is not None:
        kwargs["cpu"] = cpu
    if compat:
        kwargs["requiresCompatibilities"] = compat
        kwargs["networkMode"] = "awsvpc"
        kwargs["memory"] = "512"
    ecs.register_task_definition(**kwargs)


def test_moto_services_without_cpu_reservation(aws):
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="web")
    _task_def(ecs, "bare")
    _task_def(ecs, "container-cpu", container_cpu=256)
    _task_def(ecs, "task-cpu", cpu="512")
    _task_def(ecs, "fargate", cpu="256", compat=["FARGATE"])
    _task_def(ecs, "fargate-and-ec2", compat=["EC2", "FARGATE"], cpu="0")
    for family in ("bare", "container-cpu", "task-cpu", "fargate", "fargate-and-ec2"):
        ecs.create_service(
            cluster="web", serviceName=f"svc-{family}", taskDefinition=family, desiredCount=0
        )

    issues = {i.resource: i.message for i in task_no_cpu_reservation(aws, REGION)}

    assert set(issues) == {"ecs/web/svc-bare", "ecs/web/svc-fargate-and-ec2"}
    assert "bare:1" in issues["ecs/web/svc-bare"]


class _TaskDefStub(_ServiceStub):
    """Serve task definitions directly so each shape can be checked on its own."""

    def __init__(self, services, task_defs):
        super().__init__(services)
        self.task_defs = task_defs
        self.described = []

    def describe_task_definition(self, taskDefinition):
        self.described.append(taskDefinition)
        return {"taskDefinition": self.task_defs[taskDefinition]}


def _td(family, containers, **extra):
    return {
        "family": family,
        "revision": 7,
        "containerDefinitions": [{"name": f"c{n}", **c} for n, c in enumerate(containers)],
        **extra,
    }


def test_cpu_reservation_shapes_and_shared_task_definition():
    task_defs = {
        "shared": _td("shared", [{}]),
        "split": _td("split", [{"cpu": 0}, {"cpu": 128}]),
        "task-level": _td("task-level", [{}], cpu="1024"),
        "fargate": _td("fargate", [{}], requiresCompatibilities=["FARGATE"]),
    }
    services = [
        {"serviceName": n, "status": "ACTIVE", "taskDefinition": td}
        for n, td in [
            ("api", "shared"),
            ("worker", "shared"),
            ("split", "split"),
            ("task-level", "task-level"),
            ("fargate", "fargate"),
        ]
    ] + [{"serviceName": "old", "status": "DRAINING", "taskDefinition": "shared"}]
    stub = _TaskDefStub(services, task_defs)

    issues = list(task_no_cpu_reservation(stub, REGION))

    assert [i.resource for i in issues] == ["ecs/web/api", "ecs/web/worker"]
    assert "shared:7" in issues[0].message
    assert stub.described.count("shared") == 1  # described once, reused by both services


def test_no_services_for_cpu_check(aws):
    assert list(task_no_cpu_reservation(aws, REGION)) == []


SM = "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db-AbCdEf"


@pytest.mark.parametrize(
    "value",
    [
        f"{SM}:password::",
        SM,
        "arn:aws:secretsmanager:eu-west-1:123456789012:secret:prod/db",  # partial ARN
        f"{SM}:password:AWSPREVIOUS:",
        f"{SM}:password::0123abcd-0123-0123-0123-0123456789ab",
        "arn:aws:secretsmanager:eu-west-1:123456789012:secret:learn-AbCdEf:learn::",
        "prod/db",
        "/prod/db/password",
        "arn:aws:ssm:eu-west-1:123456789012:parameter/prod/db",
        "arn:aws-cn:secretsmanager:cn-north-1:123456789012:secret:prod/db-AbCdEf:password::",
        "arn:aws-us-gov:ssm:us-gov-west-1:123456789012:parameter/a",
    ],
)
def test_valid_secret_references_are_left_alone(value):
    assert _bad_value_from(value) is None


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("", "empty"),
        ("   ", "empty"),
        (f" {SM}:password::", "whitespace"),
        (f"{SM}:password::\n", "whitespace"),
        (f"{SM}:password::{SM}:password::", "more than one ARN"),  # the real incident
        ("arn:aws:secretsmanager:eu-west-1:123456789012", "incomplete"),
        ("arn:aws:secretsmanager:eu-west-1:123456789012:secret:", "does not name a secret"),
        ("arn:aws:secretsmanager:eu-west-1:123456789012:parameter/x", "does not name a secret"),
        (f"{SM}:password:AWSCURRENT:0123:extra", "more than key:stage:version"),
        ("arn:aws:s3:::bucket", "points at s3"),
        ("arn:aws:ssm:eu-west-1:123456789012:document/x", "no parameter"),
    ],
)
def test_broken_secret_references_say_what_is_wrong(value, expected):
    assert expected in _bad_value_from(value)


class _RevisionStub(_TaskDefStub):
    """Add the paginated list of ACTIVE task definitions to the task definition stub."""

    operation = ""

    def get_paginator(self, operation):
        self.operation = operation
        return self

    def paginate(self, **kwargs):
        if self.operation == "list_task_definitions":
            assert kwargs == {"status": "ACTIVE"}
            return [{"taskDefinitionArns": list(self.task_defs)}]
        return super().paginate(**kwargs)


def _rev(family, revision, secrets=(), options=()):
    arn = f"arn:aws:ecs:{REGION}:123456789012:task-definition/{family}:{revision}"
    container = {
        "name": "web",
        "secrets": [{"name": n, "valueFrom": v} for n, v in secrets],
        "logConfiguration": {
            "logDriver": "splunk",
            "secretOptions": [{"name": n, "valueFrom": v} for n, v in options],
        },
    }
    return arn, {"family": family, "revision": revision, "containerDefinitions": [container]}


def test_secret_references_in_use_and_in_latest_revisions():
    doubled = f"{SM}:password::{SM}:password::"
    good = [("DB_PASS", f"{SM}:password::")]
    revisions = dict(
        [
            _rev("api", 1, good),
            _rev("api", 2, good + [("API_KEY", doubled)]),  # latest, nothing runs it: rolled back
            _rev("worker", 1, [("TOKEN", "arn:aws:s3:::bucket")]),  # old and unused: ignored
            _rev("worker", 2, good, options=[("splunk-token", "")]),  # latest, a log option
            _rev("job", 3, [("A", doubled), ("B", " x")]),  # in use by two services
        ]
    )
    arn = lambda family, rev: f"arn:aws:ecs:{REGION}:123456789012:task-definition/{family}:{rev}"  # noqa: E731
    services = [
        {"serviceName": "api", "status": "ACTIVE", "taskDefinition": arn("api", 1)},
        {"serviceName": "job-a", "status": "ACTIVE", "taskDefinition": arn("job", 3)},
        {"serviceName": "job-b", "status": "ACTIVE", "taskDefinition": arn("job", 3)},
        {"serviceName": "gone", "status": "INACTIVE", "taskDefinition": arn("worker", 1)},
    ]
    stub = _RevisionStub(services, revisions)

    issues = list(task_secret_ref_malformed(stub, REGION))

    by_resource = {}
    for i in issues:
        by_resource.setdefault(i.resource, []).append(i)
    assert sorted(by_resource) == [
        "ecs-task-definition/api:2",
        "ecs-task-definition/job:3",
        "ecs-task-definition/worker:2",
    ]
    (api,) = by_resource["ecs-task-definition/api:2"]
    assert api.severity == Severity.MEDIUM
    assert "secret 'API_KEY'" in api.message
    assert "latest revision, no service uses it yet" in api.message
    assert "TaskFailedToStart" in api.message
    assert "123456789012" not in api.message  # the ARN is not echoed

    job = by_resource["ecs-task-definition/job:3"]
    assert [i.severity for i in job] == [Severity.HIGH, Severity.HIGH]
    assert all("used by service web/job-a, web/job-b" in i.message for i in job)

    (worker,) = by_resource["ecs-task-definition/worker:2"]
    assert "log option 'splunk-token' has an empty valueFrom" in worker.message
    # the shared revision is described once, and the old unused revision never
    assert stub.described.count(arn("job", 3)) == 1
    assert arn("worker", 1) not in stub.described


def test_clean_task_definitions_report_nothing():
    revisions = dict([_rev("api", 1, [("DB", f"{SM}:password::")]), _rev("api", 2)])
    services = [
        {
            "serviceName": "api",
            "status": "ACTIVE",
            "taskDefinition": f"arn:aws:ecs:{REGION}:123456789012:task-definition/api:2",
        }
    ]
    assert list(task_secret_ref_malformed(_RevisionStub(services, revisions), REGION)) == []


def test_moto_broken_latest_revision_behind_a_good_service(aws):
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="web")

    def register(family, secrets):
        ecs.register_task_definition(
            family=family,
            containerDefinitions=[
                {
                    "name": "app",
                    "image": "nginx",
                    "memory": 128,
                    "secrets": [{"name": n, "valueFrom": v} for n, v in secrets],
                }
            ],
        )

    register("app", [("DB", f"{SM}:password::")])
    register("app", [("DB", f"{SM}:password::{SM}:password::")])
    register("ok", [("DB", f"{SM}:password::")])
    ecs.create_service(cluster="web", serviceName="app", taskDefinition="app:1", desiredCount=0)

    issues = list(task_secret_ref_malformed(aws, REGION))

    assert [(i.resource, i.severity) for i in issues] == [
        ("ecs-task-definition/app:2", Severity.MEDIUM)
    ]
    assert "container 'app' secret 'DB'" in issues[0].message


def test_no_task_definitions_for_secret_reference_check(aws):
    assert list(task_secret_ref_malformed(aws, REGION)) == []
