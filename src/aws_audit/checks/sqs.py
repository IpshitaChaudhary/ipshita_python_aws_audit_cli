"""SQS checks."""

from __future__ import annotations

import json
from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

_RETRY_HINT = "a message that always fails is retried until it expires"


@check(
    "sqs.no-dead-letter-queue",
    "SQS queues send failing messages to a dead-letter queue",
    Severity.MEDIUM,
)
def no_dead_letter_queue(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Queues without a redrive policy retry poison messages forever.

    Without a dead-letter queue, a message the consumer can never process
    goes back on the queue after every visibility timeout. Each retry calls
    the downstream system again, and a burst of bad messages turns into a
    retry storm that can take that system down. Queues that are themselves
    the dead-letter queue of another queue are not flagged.
    """
    sqs = session.client("sqs", region_name=region)
    urls = [
        url
        for page in sqs.get_paginator("list_queues").paginate()
        for url in page.get("QueueUrls", [])
    ]
    attrs = {
        url: sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
        for url in urls
    }
    dlq_arns = set()
    for a in attrs.values():
        if "RedrivePolicy" in a:
            dlq_arns.add(json.loads(a["RedrivePolicy"]).get("deadLetterTargetArn"))

    for url in sorted(urls):
        a = attrs[url]
        name = url.rsplit("/", 1)[-1]
        if a.get("QueueArn") in dlq_arns:
            continue
        if "RedrivePolicy" not in a:
            yield Issue(f"sqs/{name}", f"no dead-letter queue; {_RETRY_HINT}")
            continue
        policy = json.loads(a["RedrivePolicy"])
        target = policy.get("deadLetterTargetArn", "")
        if target not in {x.get("QueueArn") for x in attrs.values()}:
            yield Issue(
                f"sqs/{name}",
                f"dead-letter queue {target.rsplit(':', 1)[-1] or '?'} does not exist "
                "in this region; failed messages have nowhere to go",
                severity=Severity.HIGH,
            )


@check(
    "sqs.dlq-has-messages",
    "Dead-letter queues are empty",
    Severity.HIGH,
)
def dlq_has_messages(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A dead-letter queue with messages holds work that failed repeatedly.

    Each message is an order, email or event that the consumer gave up on.
    Nothing retries them, so they sit there until the retention period ends
    and are then lost. Having a dead-letter queue (see sqs.no-dead-letter-queue)
    only helps if someone looks at it.
    """
    sqs = session.client("sqs", region_name=region)
    urls = [
        url
        for page in sqs.get_paginator("list_queues").paginate()
        for url in page.get("QueueUrls", [])
    ]
    attrs = {
        url: sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["All"])["Attributes"]
        for url in urls
    }
    dlq_arns = {
        json.loads(a["RedrivePolicy"]).get("deadLetterTargetArn")
        for a in attrs.values()
        if "RedrivePolicy" in a
    }
    for url in sorted(urls):
        a = attrs[url]
        if a.get("QueueArn") not in dlq_arns:
            continue
        waiting = int(a.get("ApproximateNumberOfMessages", 0)) + int(
            a.get("ApproximateNumberOfMessagesNotVisible", 0)
        )
        if waiting:
            name = url.rsplit("/", 1)[-1]
            yield Issue(
                f"sqs/{name}",
                f"{waiting} message(s) in the dead-letter queue; they failed repeatedly "
                "and nothing will retry them",
            )
