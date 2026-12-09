from datetime import datetime, timedelta, timezone

from conftest import REGION

from aws_audit.checks import cloudwatch
from aws_audit.checks.cloudwatch import alarm_no_actions, alarm_no_data

TOPIC = "arn:aws:sns:eu-west-1:123456789012:alerts"


def _alarm(aws, name, **kw):
    cw = aws.client("cloudwatch", region_name=REGION)
    cw.put_metric_alarm(
        AlarmName=name,
        MetricName="CPUUtilization",
        Namespace="AWS/EC2",
        Statistic="Average",
        Period=300,
        EvaluationPeriods=1,
        Threshold=80,
        ComparisonOperator="GreaterThanThreshold",
        **kw,
    )


def test_alarm_without_action_is_flagged(aws):
    _alarm(aws, "cpu-high")
    issues = list(alarm_no_actions(aws, REGION))
    assert [i.resource for i in issues] == ["cloudwatch/cpu-high"]
    assert "nobody is told" in issues[0].message


def test_alarm_with_action_is_fine(aws):
    _alarm(aws, "cpu-high", AlarmActions=[TOPIC])
    assert list(alarm_no_actions(aws, REGION)) == []


def test_disabled_actions_are_flagged(aws):
    _alarm(aws, "cpu-high", AlarmActions=[TOPIC], ActionsEnabled=False)
    issues = list(alarm_no_actions(aws, REGION))
    assert [i.resource for i in issues] == ["cloudwatch/cpu-high"]
    assert "disabled" in issues[0].message


def _state(aws, name, value):
    aws.client("cloudwatch", region_name=REGION).set_alarm_state(
        AlarmName=name, StateValue=value, StateReason="test"
    )


def test_new_alarm_without_data_is_not_flagged_yet(aws):
    _alarm(aws, "cpu-high", AlarmActions=[TOPIC])
    _state(aws, "cpu-high", "INSUFFICIENT_DATA")
    assert list(alarm_no_data(aws, REGION)) == []


def test_alarm_without_data_for_days_is_flagged(aws, monkeypatch):
    _alarm(aws, "cpu-high", AlarmActions=[TOPIC])
    _state(aws, "cpu-high", "INSUFFICIENT_DATA")
    later = datetime.now(timezone.utc) + timedelta(days=3)
    monkeypatch.setattr(cloudwatch, "_now", lambda: later)
    issues = list(alarm_no_data(aws, REGION))
    assert [i.resource for i in issues] == ["cloudwatch/cpu-high"]
    assert "cannot fire" in issues[0].message


def test_alarm_with_state_is_not_flagged_as_no_data(aws, monkeypatch):
    _alarm(aws, "cpu-high", AlarmActions=[TOPIC])
    _state(aws, "cpu-high", "OK")
    later = datetime.now(timezone.utc) + timedelta(days=3)
    monkeypatch.setattr(cloudwatch, "_now", lambda: later)
    assert list(alarm_no_data(aws, REGION)) == []
