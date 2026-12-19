"""ECS checks."""

from __future__ import annotations

import re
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


# "arn:" that starts a value or follows a ":" is a new ARN; "learn:" inside a name is not.
_ARN_START = re.compile(r"(?:^|(?<=:))arn:")
# arn:aws:secretsmanager:REGION:ACCOUNT:secret:NAME[:JSON_KEY[:VERSION_STAGE[:VERSION_ID]]]
_MAX_SECRET_ARN_PARTS = 10


@check(
    "ecs.task-secret-ref-malformed",
    "ECS task definitions have well-formed secret references",
    Severity.HIGH,
)
def task_secret_ref_malformed(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Task definitions with a secret `valueFrom` that ECS cannot resolve.

    A task whose secret cannot be fetched never starts: it stops with
    TaskFailedToStart before the container runs. A revision is scanned when a
    service uses it, and also when it is the latest revision of its family. The
    second case matters because a deployment circuit breaker rolls the service
    back to the previous revision, which hides the broken one until the next
    person deploys it. HIGH when a service uses the revision, MEDIUM when none
    does.

    Only shapes that are certainly broken are reported, so valid forms (a
    secret name, a partial ARN, `:KEY::`, `:KEY:STAGE:`, SSM parameter names
    and ARNs, any partition) never show up: an empty value, leading or trailing
    whitespace or a line break, more than one ARN pasted into one value, an ARN
    for a service other than Secrets Manager or SSM, an incomplete ARN, and a
    Secrets Manager ARN with more fields than the format has. Whether the
    secret exists, or holds the JSON key, is not checked: that would mean
    reading secret values.
    """
    ecs = session.client("ecs", region_name=region)
    used_by: dict[str, list[str]] = {}
    for cluster, svc in _active_services(session, region):
        used_by.setdefault(svc["taskDefinition"], []).append(f"{cluster}/{svc['serviceName']}")

    scan = set(used_by) | _latest_revisions(ecs)
    found: list[Issue] = []
    for arn in scan:
        td = ecs.describe_task_definition(taskDefinition=arn)["taskDefinition"]
        services = sorted(used_by.get(arn, []))
        for where, problem in _secret_ref_problems(td):
            tail = (
                f"; used by service {', '.join(services)}"
                if services
                else "; latest revision, no service uses it yet"
            )
            found.append(
                Issue(
                    f"ecs-task-definition/{td['family']}:{td['revision']}",
                    f"{where} {problem}; tasks stop with TaskFailedToStart{tail}",
                    Severity.HIGH if services else Severity.MEDIUM,
                )
            )
    yield from sorted(found, key=lambda i: (i.resource, i.message))


def _latest_revisions(ecs) -> set[str]:
    """ARN of the highest ACTIVE revision of every task definition family."""
    best: dict[str, tuple[int, str]] = {}
    for page in ecs.get_paginator("list_task_definitions").paginate(status="ACTIVE"):
        for arn in page["taskDefinitionArns"]:
            family, _, revision = arn.rsplit("/", 1)[-1].rpartition(":")
            if int(revision) > best.get(family, (0, ""))[0]:
                best[family] = (int(revision), arn)
    return {arn for _, arn in best.values()}


def _secret_ref_problems(td: dict) -> Iterator[tuple[str, str]]:
    """Yield (where, what is wrong) for each broken secret reference in a task definition."""
    for container in td.get("containerDefinitions", []):
        refs = [("secret", s) for s in container.get("secrets", [])]
        options = (container.get("logConfiguration") or {}).get("secretOptions", [])
        refs += [("log option", s) for s in options]
        for kind, ref in refs:
            problem = _bad_value_from(ref.get("valueFrom", ""))
            if problem:
                yield f"container '{container['name']}' {kind} '{ref['name']}'", problem


def _bad_value_from(value: str) -> str | None:
    """Say what is wrong with a secret `valueFrom`, or None if it may be valid."""
    if not value.strip():
        return "has an empty valueFrom"
    if value != value.strip() or "\n" in value or "\r" in value:
        return "has whitespace or a line break around the valueFrom"
    if len(_ARN_START.findall(value)) > 1:
        return "has more than one ARN in the valueFrom (pasted twice?)"
    if not value.startswith("arn:"):
        return None  # a bare secret or parameter name
    parts = value.split(":")
    if len(parts) < 6 or not parts[5]:
        return "has an incomplete ARN as the valueFrom"
    service, resource = parts[2], parts[5]
    if service == "secretsmanager":
        if resource != "secret" or len(parts) < 7 or not parts[6]:
            return "has a Secrets Manager ARN that does not name a secret"
        if len(parts) > _MAX_SECRET_ARN_PARTS:
            return "has a Secrets Manager ARN with more than key:stage:version after the name"
        return None
    if service == "ssm":
        return None if resource.startswith("parameter") else "has an SSM ARN that is no parameter"
    return f"points at {service or 'an empty service'}; ECS reads only Secrets Manager and SSM"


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
