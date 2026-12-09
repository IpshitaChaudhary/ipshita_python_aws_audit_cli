from datetime import datetime, timedelta, timezone

from conftest import REGION

from aws_audit.checks import secretsmanager as mod


def _later(monkeypatch, days):
    later = datetime.now(timezone.utc) + timedelta(days=days)
    monkeypatch.setattr(mod, "_now", lambda: later)


def test_never_read_secret_is_flagged_after_90_days(aws, monkeypatch):
    aws.client("secretsmanager", region_name=REGION).create_secret(Name="db", SecretString="x")
    assert list(mod.secret_unused(aws, REGION)) == []  # new
    _later(monkeypatch, 100)
    issues = list(mod.secret_unused(aws, REGION))
    assert [i.resource for i in issues] == ["secret/db"]
    assert "never read" in issues[0].message


def test_secret_scheduled_for_deletion_is_skipped(aws, monkeypatch):
    sm = aws.client("secretsmanager", region_name=REGION)
    sm.create_secret(Name="db", SecretString="x")
    sm.delete_secret(SecretId="db", RecoveryWindowInDays=7)
    _later(monkeypatch, 100)
    assert list(mod.secret_unused(aws, REGION)) == []


class _Pages:
    def __init__(self, secrets):
        self.secrets = secrets

    def paginate(self):
        yield {"SecretList": self.secrets}


class _StubSession:
    """moto does not track reads, so feed list_secrets directly."""

    def __init__(self, secrets):
        self.secrets = secrets

    def client(self, service, region_name):
        return self

    def get_paginator(self, name):
        return _Pages(self.secrets)


def test_recently_read_secret_is_fine_and_old_read_is_flagged():
    now = datetime.now(timezone.utc)
    old = now - timedelta(days=200)
    stub = _StubSession(
        [
            {"Name": "fresh", "CreatedDate": old, "LastAccessedDate": now - timedelta(days=2)},
            {"Name": "stale", "CreatedDate": old, "LastAccessedDate": now - timedelta(days=120)},
        ]
    )
    issues = list(mod.secret_unused(stub, REGION))
    assert [i.resource for i in issues] == ["secret/stale"]
    assert "not read since" in issues[0].message
