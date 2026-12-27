import json

from conftest import REGION

from aws_audit.checks.sqs import _queue_attributes, no_dead_letter_queue
from aws_audit.models import Severity


def _redrive(arn):
    return {"RedrivePolicy": json.dumps({"deadLetterTargetArn": arn, "maxReceiveCount": 5})}


def _arn(sqs, url):
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]


def test_queue_without_dlq_is_flagged(aws):
    sqs = aws.client("sqs", region_name=REGION)
    sqs.create_queue(QueueName="orders")
    issues = list(no_dead_letter_queue(aws, REGION))
    assert [i.resource for i in issues] == ["sqs/orders"]
    assert issues[0].severity is None  # check default (medium)
    assert "no dead-letter queue" in issues[0].message


def test_queue_with_dlq_and_the_dlq_itself_are_fine(aws):
    sqs = aws.client("sqs", region_name=REGION)
    dlq = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
    sqs.create_queue(QueueName="orders", Attributes=_redrive(_arn(sqs, dlq)))
    assert list(no_dead_letter_queue(aws, REGION)) == []


def test_deleted_dlq_is_high(aws):
    sqs = aws.client("sqs", region_name=REGION)
    dlq = sqs.create_queue(QueueName="deleted-dlq")["QueueUrl"]
    sqs.create_queue(QueueName="orders", Attributes=_redrive(_arn(sqs, dlq)))
    sqs.delete_queue(QueueUrl=dlq)
    issues = list(no_dead_letter_queue(aws, REGION))
    assert [i.resource for i in issues] == ["sqs/orders"]
    assert issues[0].severity is Severity.HIGH
    assert "deleted-dlq does not exist" in issues[0].message


def test_no_queues(aws):
    assert list(no_dead_letter_queue(aws, REGION)) == []


def test_dlq_with_messages_is_flagged(aws):
    from aws_audit.checks.sqs import dlq_has_messages

    sqs = aws.client("sqs", region_name=REGION)
    dlq = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
    sqs.create_queue(QueueName="orders", Attributes=_redrive(_arn(sqs, dlq)))
    assert list(dlq_has_messages(aws, REGION)) == []  # empty DLQ is fine
    sqs.send_message(QueueUrl=dlq, MessageBody="failed")
    sqs.send_message(QueueUrl=dlq, MessageBody="failed again")
    issues = list(dlq_has_messages(aws, REGION))
    assert [i.resource for i in issues] == ["sqs/orders-dlq"]
    assert "2 message(s)" in issues[0].message
    assert issues[0].severity is None  # check default (high)


def test_normal_queue_with_messages_is_not_a_dlq(aws):
    from aws_audit.checks.sqs import dlq_has_messages

    sqs = aws.client("sqs", region_name=REGION)
    url = sqs.create_queue(QueueName="orders")["QueueUrl"]
    sqs.send_message(QueueUrl=url, MessageBody="work")
    assert list(dlq_has_messages(aws, REGION)) == []


def _alarm(
    aws, queue, name="queue-age", metric="ApproximateAgeOfOldestMessage", namespace="AWS/SQS"
):
    aws.client("cloudwatch", region_name=REGION).put_metric_alarm(
        AlarmName=name,
        Namespace=namespace,
        MetricName=metric,
        Dimensions=[{"Name": "QueueName", "Value": queue}],
        Statistic="Maximum",
        Period=300,
        EvaluationPeriods=1,
        Threshold=600,
        ComparisonOperator="GreaterThanThreshold",
    )


def _math_alarm(aws, queue, name="queue-rate"):
    """An alarm on an expression: the queue is named inside the metric it reads."""
    metric = {
        "Namespace": "AWS/SQS",
        "MetricName": "NumberOfMessagesReceived",
        "Dimensions": [{"Name": "QueueName", "Value": queue}],
    }
    aws.client("cloudwatch", region_name=REGION).put_metric_alarm(
        AlarmName=name,
        EvaluationPeriods=1,
        Threshold=100,
        ComparisonOperator="GreaterThanThreshold",
        Metrics=[
            {
                "Id": "received",
                "MetricStat": {"Metric": metric, "Period": 300, "Stat": "Sum"},
                "ReturnData": False,
            },
            {"Id": "per_minute", "Expression": "received / 5", "ReturnData": True},
        ],
    )


def _issues(aws):
    from aws_audit.checks.sqs import queue_no_backlog_alarm

    return list(queue_no_backlog_alarm(aws, REGION))


def test_queue_without_an_alarm_is_flagged(aws):
    aws.client("sqs", region_name=REGION).create_queue(QueueName="orders")
    issues = _issues(aws)
    assert [i.resource for i in issues] == ["sqs/orders"]
    assert issues[0].severity is None  # the check's own level: low
    assert "no CloudWatch alarm on this queue" in issues[0].message
    assert "ApproximateAgeOfOldestMessage" in issues[0].message


def test_any_alarm_on_the_queue_counts(aws):
    sqs = aws.client("sqs", region_name=REGION)
    for name in ("orders", "emails"):
        sqs.create_queue(QueueName=name)
    _alarm(aws, "orders")
    _alarm(
        aws, "emails", name="emails-sent", metric="NumberOfMessagesSent"
    )  # threshold is not judged
    assert _issues(aws) == []


def test_metric_math_alarm_counts(aws):
    aws.client("sqs", region_name=REGION).create_queue(QueueName="orders")
    _math_alarm(aws, "orders")
    assert _issues(aws) == []


def test_alarm_on_another_queue_or_namespace_does_not_count(aws):
    sqs = aws.client("sqs", region_name=REGION)
    for name in ("orders", "billing"):
        sqs.create_queue(QueueName=name)
    _alarm(aws, "billing")
    _alarm(aws, "orders", name="custom", metric="Depth", namespace="Custom/App")
    assert [i.resource for i in _issues(aws)] == ["sqs/orders"]


def test_dead_letter_queue_is_skipped(aws):
    sqs = aws.client("sqs", region_name=REGION)
    dlq = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
    sqs.create_queue(QueueName="orders", Attributes=_redrive(_arn(sqs, dlq)))
    _alarm(aws, "orders")
    assert _issues(aws) == []  # sqs.dlq-has-messages covers the dead-letter queue


def test_queue_read_by_an_enabled_lambda_trigger_is_medium(aws):
    from test_lambda import _fn, _role

    sqs = aws.client("sqs", region_name=REGION)
    role = _role(aws)
    _fn(aws, role, "order-sync", "python3.12")
    _fn(aws, role, "paused-worker", "python3.12")
    lam = aws.client("lambda", region_name=REGION)
    for queue, function, enabled in (
        ("orders", "order-sync", True),
        ("paused", "paused-worker", False),
    ):
        arn = _arn(sqs, sqs.create_queue(QueueName=queue)["QueueUrl"])
        lam.create_event_source_mapping(FunctionName=function, EventSourceArn=arn, Enabled=enabled)
    sqs.create_queue(QueueName="plain")

    found = {i.resource: i for i in _issues(aws)}

    assert sorted(found) == ["sqs/orders", "sqs/paused", "sqs/plain"]
    assert found["sqs/orders"].severity == Severity.MEDIUM
    assert "enabled Lambda trigger reads it" in found["sqs/orders"].message
    assert found["sqs/paused"].severity is None  # trigger disabled: nothing is draining it
    assert found["sqs/plain"].severity is None


def test_no_queues_means_no_findings(aws):
    assert _issues(aws) == []


class _PagedSqs:
    """Stand-in client whose list_queues answer is split over three pages."""

    def get_paginator(self, operation):
        assert operation == "list_queues"
        return self

    def paginate(self):
        return iter([{"QueueUrls": ["https://sqs/q/a"]}, {"QueueUrls": ["https://sqs/q/b"]}, {}])

    def get_queue_attributes(self, QueueUrl, AttributeNames):
        return {"Attributes": {"QueueArn": "arn:sqs:" + QueueUrl.rsplit("/", 1)[-1]}}


def test_queue_listing_reads_every_page():
    attrs = _queue_attributes(_PagedSqs())
    assert {url: a["QueueArn"] for url, a in attrs.items()} == {
        "https://sqs/q/a": "arn:sqs:a",
        "https://sqs/q/b": "arn:sqs:b",
    }
