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
