"""Auto Scaling checks (EC2 Auto Scaling groups and Application Auto Scaling targets)."""

from __future__ import annotations

from collections.abc import Iterator

import boto3
from botocore.exceptions import ClientError

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# Application Auto Scaling namespaces worth checking. Each one is a cheap describe call.
_APP_NAMESPACES = [
    "ecs",
    "dynamodb",
    "rds",
    "elasticache",
    "lambda",
    "sagemaker",
    "ec2",
    "kafka",
    "neptune",
]

# ASG processes that stop the group from following its scaling rules.
_SCALING_PROCESSES = {"Launch", "Terminate", "AlarmNotification", "ScheduledActions"}

_SCALE_IN_COST = "capacity added for a peak is never removed, so you keep paying for it"


@check(
    "autoscaling.scaling-suspended",
    "Auto Scaling is not left paused",
    Severity.MEDIUM,
)
def scaling_suspended(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Scaling paused for an event (a sale, a migration) and never resumed.

    Pausing scale-in before a traffic peak is a common, sensible step. Forgetting
    to resume it afterwards is the expensive part.
    """
    asg = session.client("autoscaling", region_name=region)
    for page in asg.get_paginator("describe_auto_scaling_groups").paginate():
        for group in page["AutoScalingGroups"]:
            paused = sorted(
                p["ProcessName"]
                for p in group.get("SuspendedProcesses") or []
                if p["ProcessName"] in _SCALING_PROCESSES
            )
            if not paused:
                continue
            msg = f"suspended processes: {', '.join(paused)}"
            if "Terminate" in paused:
                msg += f"; scale-in cannot happen, {_SCALE_IN_COST}"
            yield Issue(f"asg/{group['AutoScalingGroupName']}", msg)

    aas = session.client("application-autoscaling", region_name=region)
    for namespace in _APP_NAMESPACES:
        try:
            targets = [
                t
                for page in aas.get_paginator("describe_scalable_targets").paginate(
                    ServiceNamespace=namespace
                )
                for t in page["ScalableTargets"]
            ]
        except ClientError as err:
            # A namespace this endpoint (or an older botocore) does not know yet.
            if err.response["Error"]["Code"] == "ValidationException":
                continue
            raise
        for target in targets:
            state = target.get("SuspendedState") or {}
            paused = [
                label
                for key, label in (
                    ("DynamicScalingInSuspended", "scale-in"),
                    ("DynamicScalingOutSuspended", "scale-out"),
                    ("ScheduledScalingSuspended", "scheduled scaling"),
                )
                if state.get(key)
            ]
            if not paused:
                continue
            msg = f"{' and '.join(paused)} suspended ({target['ScalableDimension']})"
            if "scale-in" in paused:
                msg += f"; {_SCALE_IN_COST}"
            if "scale-out" in paused:
                msg += "; it cannot grow under load"
            yield Issue(f"{namespace}/{target['ResourceId']}", msg)


@check(
    "autoscaling.warm-pool-running",
    "Auto Scaling warm pools are not left running",
    Severity.LOW,
)
def warm_pool_running(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Warm pools in the Running state, kept warm for a peak and never switched back.

    A Running pool keeps its spare instances powered on, so each one is billed
    like any other server while it serves no traffic. A Stopped pool keeps the
    same instances ready for the cost of their disks only. Running is the right
    choice for a planned peak (a sale) because the instances join fastest, so the
    finding is the reminder to delete the pool, or switch it to Stopped, once the
    peak is over. Pools being deleted are skipped. A pool that does not state
    its mode is Stopped.
    """
    asg = session.client("autoscaling", region_name=region)
    for page in asg.get_paginator("describe_auto_scaling_groups").paginate():
        for group in page["AutoScalingGroups"]:
            pool = group.get("WarmPoolConfiguration") or {}
            if pool.get("PoolState") != "Running" or pool.get("Status") == "PendingDelete":
                continue
            size = group.get("WarmPoolSize")
            held = f"{size} instance(s)" if size is not None else "its instances"
            yield Issue(
                f"asg/{group['AutoScalingGroupName']}",
                f"warm pool is Running and holds {held}, each billed as a running server while "
                "it serves no traffic; delete the pool or switch it to Stopped after the peak",
            )


@check(
    "autoscaling.at-max-capacity",
    "Auto Scaling groups and ECS services are not pinned at their maximum",
    Severity.MEDIUM,
)
def at_max_capacity(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Scaling targets already running at their ceiling, so more load adds nothing.

    A group or service that scales between a minimum and a maximum is meant to
    grow when load rises. One that already sits at its maximum cannot: requests
    queue or fail until someone raises the limit by hand. It is a point-in-time
    reading, so a hit during a real peak is expected; a hit on a quiet day means
    the ceiling was set too low (or capacity was raised by hand to the limit
    before an event). Fixed-size targets (minimum equal to maximum) are skipped.
    Covers EC2 Auto Scaling groups and ECS services with a scalable target.
    """
    asg = session.client("autoscaling", region_name=region)
    for page in asg.get_paginator("describe_auto_scaling_groups").paginate():
        for group in page["AutoScalingGroups"]:
            low, high = group["MinSize"], group["MaxSize"]
            want = group["DesiredCapacity"]
            if low < high and want >= high:
                yield Issue(
                    f"asg/{group['AutoScalingGroupName']}",
                    f"desired capacity {want} is the maximum ({high}); if load rises no "
                    "instance is added; raise the maximum or confirm that is the ceiling",
                )
    yield from _ecs_services_at_max(session, region)


def _ecs_services_at_max(session: boto3.Session, region: str) -> Iterator[Issue]:
    aas = session.client("application-autoscaling", region_name=region)
    ecs = session.client("ecs", region_name=region)
    by_cluster: dict[str, dict[str, dict]] = {}
    pages = aas.get_paginator("describe_scalable_targets").paginate(
        ServiceNamespace="ecs", ScalableDimension="ecs:service:DesiredCount"
    )
    for page in pages:
        for target in page["ScalableTargets"]:
            if target["MinCapacity"] >= target["MaxCapacity"]:
                continue
            _, cluster, service = target["ResourceId"].split("/", 2)  # service/<cluster>/<name>
            by_cluster.setdefault(cluster, {})[service] = target
    for cluster, targets in sorted(by_cluster.items()):
        names = sorted(targets)
        for start in range(0, len(names), 10):  # describe_services takes 10 at a time
            resp = ecs.describe_services(cluster=cluster, services=names[start : start + 10])
            for svc in sorted(resp["services"], key=lambda s: s["serviceName"]):
                target = targets[svc["serviceName"]]
                if svc["desiredCount"] >= target["MaxCapacity"]:
                    yield Issue(
                        f"ecs/{target['ResourceId']}",
                        f"desired count {svc['desiredCount']} is the maximum "
                        f"({target['MaxCapacity']}); if load rises no task is added; "
                        "raise the maximum or confirm that is the ceiling",
                    )


def _template_spec(group: dict) -> dict | None:
    """The launch template an ASG launches from, directly or via a mixed instances policy."""
    if group.get("LaunchTemplate"):
        return group["LaunchTemplate"]
    mixed = group.get("MixedInstancesPolicy") or {}
    return (mixed.get("LaunchTemplate") or {}).get("LaunchTemplateSpecification")


@check(
    "autoscaling.launch-template-imdsv1",
    "Auto Scaling launch templates require IMDSv2",
    Severity.HIGH,
)
def launch_template_imdsv1(session: boto3.Session, region: str) -> Iterator[Issue]:
    """ASGs whose launch template still allows IMDSv1.

    Fixing running instances one by one (ec2.imdsv2-not-required) does not
    stick: the next scale-out or instance refresh launches from the template
    again, with IMDSv1 back on. The template is the place to fix it.
    """
    asg = session.client("autoscaling", region_name=region)
    ec2 = session.client("ec2", region_name=region)
    cache: dict[tuple[str, str], dict | None] = {}
    for page in asg.get_paginator("describe_auto_scaling_groups").paginate():
        for group in page["AutoScalingGroups"]:
            spec = _template_spec(group)
            if not spec:
                continue  # launch configurations are deprecated and out of scope here
            ident = spec.get("LaunchTemplateId") or spec.get("LaunchTemplateName")
            version = spec.get("Version") or "$Default"
            key = (ident, version)
            if key not in cache:
                by = "LaunchTemplateId" if spec.get("LaunchTemplateId") else "LaunchTemplateName"
                try:
                    versions = ec2.describe_launch_template_versions(
                        **{by: ident}, Versions=[version]
                    )["LaunchTemplateVersions"]
                except ClientError as err:
                    code = err.response["Error"]["Code"]
                    if not code.startswith("InvalidLaunchTemplate"):
                        raise
                    versions = []
                cache[key] = versions[0] if versions else None
            lt = cache[key]
            if lt is None:
                continue
            opts = lt.get("LaunchTemplateData", {}).get("MetadataOptions") or {}
            if opts.get("HttpEndpoint") == "disabled" or opts.get("HttpTokens") == "required":
                continue
            yield Issue(
                f"asg/{group['AutoScalingGroupName']}",
                f"launch template {lt.get('LaunchTemplateName', ident)} "
                f"(version {lt.get('VersionNumber', version)}) allows IMDSv1; every new "
                "instance starts without the IMDSv2 requirement",
            )
