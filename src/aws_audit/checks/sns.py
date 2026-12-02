"""SNS checks."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

_PENDING = "PendingConfirmation"


@check(
    "sns.subscription-pending",
    "SNS subscriptions are confirmed",
    Severity.MEDIUM,
)
def pending_subscriptions(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Subscriptions nobody confirmed never receive a message.

    An email subscription stays in PendingConfirmation until someone clicks the
    link AWS sends. Until then a CloudWatch alarm can fire on time and still
    reach no one. Endpoints (email addresses, phone numbers) are not printed.
    """
    sns = session.client("sns", region_name=region)
    by_topic: dict[str, list[dict]] = defaultdict(list)
    for page in sns.get_paginator("list_subscriptions").paginate():
        for sub in page["Subscriptions"]:
            by_topic[sub["TopicArn"]].append(sub)
    for topic, subs in sorted(by_topic.items()):
        pending = [s for s in subs if s.get("SubscriptionArn") == _PENDING]
        if not pending:
            continue
        protocols = ", ".join(sorted({s.get("Protocol", "?") for s in pending}))
        name = topic.rsplit(":", 1)[-1]
        if len(pending) == len(subs):
            yield Issue(
                f"sns/{name}",
                f"all {len(subs)} subscription(s) are unconfirmed ({protocols}); "
                "messages and alarms sent to this topic reach nobody",
                severity=Severity.HIGH,
            )
        else:
            yield Issue(
                f"sns/{name}",
                f"{len(pending)} of {len(subs)} subscriptions are unconfirmed ({protocols}) "
                "and receive nothing",
            )
