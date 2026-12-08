import json

from conftest import REGION

from aws_audit.checks.ecs import agent_disconnected, no_circuit_breaker, single_task_service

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
