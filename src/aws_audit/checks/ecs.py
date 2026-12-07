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


@check(
    "ecs.no-circuit-breaker",
    "ECS services roll back failed deployments",
    Severity.MEDIUM,
)
def no_circuit_breaker(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Rolling-update services without the deployment circuit breaker.

    Without it, a deployment whose tasks never get healthy (bad image,
    failing health check, no capacity) keeps retrying for hours and the
    pipeline just waits. With it, ECS stops the deployment and can roll
    back to the last working version on its own.
    """
    ecs = session.client("ecs", region_name=region)
    clusters = [
        arn for page in ecs.get_paginator("list_clusters").paginate() for arn in page["clusterArns"]
    ]
    for cluster in sorted(clusters):
        arns = [
            arn
            for page in ecs.get_paginator("list_services").paginate(cluster=cluster)
            for arn in page["serviceArns"]
        ]
        name = cluster.rsplit("/", 1)[-1]
        for batch in _chunks(arns, 10):
            for svc in ecs.describe_services(cluster=cluster, services=batch)["services"]:
                controller = (svc.get("deploymentController") or {}).get("type", "ECS")
                if controller != "ECS" or svc.get("status") != "ACTIVE":
                    continue  # CodeDeploy / external deployments have their own rollback
                breaker = (svc.get("deploymentConfiguration") or {}).get(
                    "deploymentCircuitBreaker"
                ) or {}
                if not breaker.get("enable"):
                    msg = "deployment circuit breaker is off; a broken deploy retries forever"
                elif not breaker.get("rollback"):
                    msg = "circuit breaker stops a failed deploy but does not roll back"
                else:
                    continue
                yield Issue(f"ecs/{name}/{svc['serviceName']}", msg)
