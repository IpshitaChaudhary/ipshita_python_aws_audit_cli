from conftest import REGION

from aws_audit.checks.sns import pending_subscriptions
from aws_audit.models import Severity

TOPIC = f"arn:aws:sns:{REGION}:123456789012:"


class _StubSession:
    """moto confirms every subscription at once, so feed list_subscriptions directly."""

    def __init__(self, subs):
        self.subs = subs

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        return self

    def paginate(self):
        return [{"Subscriptions": self.subs}]


def _sub(topic, arn, protocol="email"):
    return {"TopicArn": TOPIC + topic, "SubscriptionArn": arn, "Protocol": protocol}


def test_all_pending_is_high():
    stub = _StubSession([_sub("alerts", "PendingConfirmation")])
    issues = list(pending_subscriptions(stub, REGION))
    assert [i.resource for i in issues] == ["sns/alerts"]
    assert issues[0].severity is Severity.HIGH
    assert "reach nobody" in issues[0].message


def test_some_pending_keeps_default_severity_and_hides_endpoints():
    stub = _StubSession(
        [
            _sub("ops", "PendingConfirmation"),
            _sub("ops", TOPIC + "ops:1111", protocol="sms"),
            _sub("quiet", TOPIC + "quiet:2222"),
        ]
    )
    issues = list(pending_subscriptions(stub, REGION))
    assert [i.resource for i in issues] == ["sns/ops"]
    assert issues[0].severity is None  # check default (medium)
    assert issues[0].message.startswith("1 of 2 subscriptions are unconfirmed (email)")
    assert "@" not in issues[0].message


def test_confirmed_subscriptions_are_fine(aws):
    sns = aws.client("sns", region_name=REGION)
    topic = sns.create_topic(Name="alerts")["TopicArn"]
    sns.subscribe(TopicArn=topic, Protocol="email", Endpoint="ops@example.com")
    assert list(pending_subscriptions(aws, REGION)) == []
