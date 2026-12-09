"""CloudWatch alarm checks."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# An alarm that has had no data for this long is not just waiting for traffic.
NO_DATA_AFTER = timedelta(hours=24)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _alarms(session: boto3.Session, region: str) -> Iterator[dict]:
    cw = session.client("cloudwatch", region_name=region)
    for page in cw.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm"]):
        yield from page["MetricAlarms"]


@check(
    "cloudwatch.alarm-no-actions",
    "CloudWatch alarms notify someone when they fire",
    Severity.MEDIUM,
)
def alarm_no_actions(session: boto3.Session, region: str) -> Iterator[Issue]:
    """An alarm with no action turns red on a console nobody is watching.

    The alarm still records the state change, but no email, page or chat
    message is sent, so the problem it was built to catch is found by a
    customer instead. Alarms whose actions are switched off are flagged too:
    that setting is easy to leave on after a maintenance window.
    """
    for a in sorted(_alarms(session, region), key=lambda x: x["AlarmName"]):
        name = a["AlarmName"]
        if not a.get("AlarmActions"):
            yield Issue(f"cloudwatch/{name}", "no alarm action; nobody is told when it fires")
        elif not a.get("ActionsEnabled", True):
            yield Issue(
                f"cloudwatch/{name}",
                "alarm actions are disabled; it fires silently",
            )


@check(
    "cloudwatch.alarm-no-data",
    "CloudWatch alarms receive data",
    Severity.LOW,
)
def alarm_no_data(session: boto3.Session, region: str) -> Iterator[Issue]:
    """An alarm stuck in INSUFFICIENT_DATA for a day is not monitoring anything.

    Usually the metric name or dimension is wrong, or the resource it watched
    was replaced (a new load balancer, a recreated queue). The alarm looks
    healthy because it is not red, yet it can never fire.
    """
    cutoff = _now() - NO_DATA_AFTER
    for a in sorted(_alarms(session, region), key=lambda x: x["AlarmName"]):
        if a["StateValue"] != "INSUFFICIENT_DATA":
            continue
        if a["StateUpdatedTimestamp"] <= cutoff:
            since = a["StateUpdatedTimestamp"].strftime("%Y-%m-%d")
            yield Issue(
                f"cloudwatch/{a['AlarmName']}",
                f"no data since {since}; the metric may not exist any more, so it cannot fire",
            )
