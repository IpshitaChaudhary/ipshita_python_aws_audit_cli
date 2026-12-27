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


_FED_BY_LAMBDA = (
    "an enabled Lambda trigger reads it, so a failing function retries the same messages "
    "while the backlog grows"
)
_FED_BY_OTHER = "if its consumer stops or keeps failing, the backlog grows"


def _watched_queues(session: boto3.Session, region: str) -> set[str]:
    """Names of the queues that any CloudWatch alarm in the region looks at.

    A queue is named either on the alarm itself or, for metric-math alarms, inside
    one of the metrics the expression reads.
    """
    cw = session.client("cloudwatch", region_name=region)
    watched: set[str] = set()
    for page in cw.get_paginator("describe_alarms").paginate(AlarmTypes=["MetricAlarm"]):
        for alarm in page["MetricAlarms"]:
            metrics = [alarm] + [
                m.get("MetricStat", {}).get("Metric", {}) for m in alarm.get("Metrics", [])
            ]
            for metric in metrics:
                if metric.get("Namespace") == "AWS/SQS":
                    watched |= {
                        d["Value"] for d in metric.get("Dimensions", []) if d["Name"] == "QueueName"
                    }
    return watched


def _lambda_fed_queues(session: boto3.Session, region: str) -> set[str]:
    """ARNs of the queues that an enabled Lambda trigger reads."""
    client = session.client("lambda", region_name=region)
    pages = client.get_paginator("list_event_source_mappings").paginate()
    return {
        m["EventSourceArn"]
        for page in pages
        for m in page["EventSourceMappings"]
        if m.get("EventSourceArn", "").split(":")[2:3] == ["sqs"]
        and m.get("State") not in ("Disabled", "Disabling")
    }


@check(
    "sqs.queue-no-backlog-alarm",
    "SQS queues have a CloudWatch alarm that would notice a growing backlog",
    Severity.LOW,
)
def queue_no_backlog_alarm(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A queue that grows for days is only noticed if something is watching it.

    When a consumer keeps failing, every message goes back on the queue after its
    visibility timeout, so the backlog (and the retries it causes) grows quietly
    until the retention period or the bill says otherwise. The usual alarms are
    ApproximateAgeOfOldestMessage and ApproximateNumberOfMessagesVisible. Any
    alarm on one of the queue's own metrics counts, whatever its threshold or
    actions (see cloudwatch.alarm-no-actions for the latter). Dead-letter queues
    are skipped, since sqs.dlq-has-messages covers them. Medium when an enabled
    Lambda trigger reads the queue, because the function can then retry the same
    failing messages at high concurrency; low otherwise.

    Not seen: alarms built from SEARCH expressions, alarms kept in another
    (central monitoring) account, and monitoring outside CloudWatch.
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
    candidates = [url for url in sorted(urls) if attrs[url].get("QueueArn") not in dlq_arns]
    if not candidates:
        return
    watched = _watched_queues(session, region)
    fed = _lambda_fed_queues(session, region)
    for url in candidates:
        name = url.rsplit("/", 1)[-1]
        if name in watched:
            continue
        triggered = attrs[url].get("QueueArn") in fed
        reader = _FED_BY_LAMBDA if triggered else _FED_BY_OTHER
        yield Issue(
            f"sqs/{name}",
            f"no CloudWatch alarm on this queue; {reader}, and nobody is told. Add an alarm on "
            "ApproximateAgeOfOldestMessage or ApproximateNumberOfMessagesVisible",
            Severity.MEDIUM if triggered else None,
        )
