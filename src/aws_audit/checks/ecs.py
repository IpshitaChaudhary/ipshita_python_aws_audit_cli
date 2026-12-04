"""ECS checks."""

from __future__ import annotations

from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check


def _chunks(items: list[str], size: int) -> Iterator[list[str]]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


@check(
    "ecs.agent-disconnected",
    "ECS container agents are connected",
    Severity.HIGH,
)
def agent_disconnected(session: boto3.Session, region: str) -> Iterator[Issue]:
    """ACTIVE container instances whose agent lost contact with ECS.

    ECS cannot place or stop tasks on an instance whose agent is
    disconnected. The instance still counts toward the cluster (and the
    bill), and a rolling deployment can hang waiting for capacity that is
    never usable. Common causes: the agent stuck at boot (for example
    waiting on instance metadata), an expired role, or no route to the
    ECS endpoint.
    """
    ecs = session.client("ecs", region_name=region)
    clusters = [
        arn for page in ecs.get_paginator("list_clusters").paginate() for arn in page["clusterArns"]
    ]
    for cluster in sorted(clusters):
        arns = [
            arn
            for page in ecs.get_paginator("list_container_instances").paginate(
                cluster=cluster, status="ACTIVE"
            )
            for arn in page["containerInstanceArns"]
        ]
        name = cluster.rsplit("/", 1)[-1]
        for batch in _chunks(arns, 100):
            resp = ecs.describe_container_instances(cluster=cluster, containerInstances=batch)
            for ci in resp["containerInstances"]:
                if ci.get("agentConnected", True):
                    continue
                tasks = ci.get("runningTasksCount", 0)
                yield Issue(
                    f"ecs/{name}/{ci.get('ec2InstanceId') or ci['containerInstanceArn']}",
                    f"agent disconnected; ECS cannot place or stop tasks here "
                    f"({tasks} task(s) reported running)",
                )
