import json

from conftest import REGION

from aws_audit.checks.sqs import no_dead_letter_queue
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
