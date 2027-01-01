"""Cost Anomaly Detection checks (account-wide, run once per scan)."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import boto3

from aws_audit.account import account_id
from aws_audit.models import Issue, Severity
from aws_audit.registry import check

CE_REGION = "us-east-1"  # the Cost Explorer API is served from one region


def _listed(ce: Any, method: str, key: str) -> list[dict]:
    """Every item of a paged Cost Explorer list call."""
    items: list[dict] = []
    params: dict[str, str] = {}
    while True:
        page = getattr(ce, method)(**params)
        items += page[key]
        if not page.get("NextPageToken"):
            return items
        params = {"NextPageToken": page["NextPageToken"]}


@check(
    "ce.anomaly-detection-silent",
    "Cost Anomaly Detection watches the account and tells someone",
    Severity.LOW,
    scope="global",
)
def anomaly_detection_silent(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A cost spike is caught within a day only if a monitor exists and someone hears of it.

    Two ways it goes quiet: the account has no monitor at all, or a monitor
    exists but no subscription with a subscriber reads it, so what it detects
    goes nowhere. Both look fine from the console until the invoice arrives.

    A monitor in an organization's management account can cover a member
    account without being visible from it, so check there too before acting on
    the no-monitor finding.
    """
    ce = session.client("ce", region_name=CE_REGION)
    monitors = _listed(ce, "get_anomaly_monitors", "AnomalyMonitors")
    if not monitors:
        yield Issue(
            account_id(session, region),
            "no Cost Anomaly Detection monitor exists, so a service whose cost suddenly "
            "jumps shows up only on the invoice. Create a services monitor and a "
            "subscription that emails someone",
        )
        return
    heard = {
        arn
        for sub in _listed(ce, "get_anomaly_subscriptions", "AnomalySubscriptions")
        if sub.get("Subscribers")
        for arn in sub.get("MonitorArnList", [])
    }
    for monitor in monitors:
        if monitor["MonitorArn"] not in heard:
            yield Issue(
                monitor["MonitorName"],
                "no alert subscription with a subscriber reads this monitor, so the "
                "anomalies it detects go to nobody. Add an email or SNS subscriber",
            )
