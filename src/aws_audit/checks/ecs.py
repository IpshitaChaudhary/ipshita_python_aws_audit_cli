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
    for name, svc in _active_services(session, region):
        controller = (svc.get("deploymentController") or {}).get("type", "ECS")
        if controller != "ECS":
            continue  # CodeDeploy / external deployments have their own rollback
        breaker = (svc.get("deploymentConfiguration") or {}).get("deploymentCircuitBreaker") or {}
        if not breaker.get("enable"):
            msg = "deployment circuit breaker is off; a broken deploy retries forever"
        elif not breaker.get("rollback"):
            msg = "circuit breaker stops a failed deploy but does not roll back"
        else:
            continue
        yield Issue(f"ecs/{name}/{svc['serviceName']}", msg)


@check(
    "ecs.single-task-service",
    "ECS services run more than one task",
    Severity.MEDIUM,
)
def single_task_service(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Replica services that run exactly one task.

    One task is one point of failure: when its host is retired, the task
    crashes, or AWS replaces the underlying instance, the service is down
    until a new task starts and passes health checks. Services scaled to 0
    on purpose and DAEMON services are skipped.
    """
    for name, svc in _active_services(session, region):
        if svc.get("schedulingStrategy", "REPLICA") != "REPLICA":
            continue
        if svc.get("desiredCount") == 1:
            yield Issue(
                f"ecs/{name}/{svc['serviceName']}",
                "desired count is 1; any task or host failure is an outage",
            )


@check(
    "ecs.task-no-cpu-reservation",
    "ECS tasks on EC2 reserve CPU",
    Severity.LOW,
)
def task_no_cpu_reservation(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Services whose tasks reserve no CPU (no task-level or container cpu).

    On the EC2 launch type the scheduler packs tasks onto a host by what
    they reserve. With no CPU reserved, only memory limits how many tasks
    share a host, and under load they all fight for the same cores with the
    minimum share. A traffic peak then shows up as slow responses and
    failing health checks even though the cluster looks half empty.
    Fargate-only task definitions are skipped: Fargate requires a CPU size.
    """
    ecs = session.client("ecs", region_name=region)
    verdicts: dict[str, str | None] = {}
    for name, svc in _active_services(session, region):
        arn = svc["taskDefinition"]
        if arn not in verdicts:
            td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
            verdicts[arn] = _cpu_gap(td)
        if verdicts[arn]:
            yield Issue(f"ecs/{name}/{svc['serviceName']}", verdicts[arn])


def _cpu_gap(td: dict) -> str | None:
    """Describe the missing reservation for a task definition, or None if CPU is reserved."""
    compat = td.get("requiresCompatibilities") or ["EC2"]
    if "EC2" not in compat:
        return None
    if int(td.get("cpu") or 0) > 0:
        return None
    if sum(int(c.get("cpu") or 0) for c in td.get("containerDefinitions", [])) > 0:
        return None
    return (
        f"task definition {td['family']}:{td['revision']} reserves no CPU; hosts are packed by "
        "memory only, so tasks starve each other when traffic peaks"
    )


def _active_services(session: boto3.Session, region: str) -> Iterator[tuple[str, dict]]:
    """Yield (cluster name, service) for every ACTIVE service in the region."""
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
                if svc.get("status") == "ACTIVE":
                    yield name, svc
