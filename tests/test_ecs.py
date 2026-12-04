import json

from conftest import REGION

from aws_audit.checks.ecs import agent_disconnected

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
