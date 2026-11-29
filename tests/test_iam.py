import datetime as dt

from conftest import REGION

from aws_audit.checks import iam as iam_checks


def _later(days):
    """Pretend the scan runs `days` days from now (keys are created 'now' in moto)."""
    return lambda: dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=days)


def _user_with_key(aws, name):
    iam = aws.client("iam", region_name=REGION)
    iam.create_user(UserName=name)
    return iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]


def test_root_mfa_reported_when_missing(aws):
    issues = list(iam_checks.root_mfa(aws, REGION))
    assert [i.resource for i in issues] == ["root"]


def test_old_access_key(aws, monkeypatch):
    key = _user_with_key(aws, "ci-deployer")
    assert list(iam_checks.old_access_keys(aws, REGION)) == []

    monkeypatch.setattr(iam_checks, "_now", _later(120))
    issues = list(iam_checks.old_access_keys(aws, REGION))
    assert [i.resource for i in issues] == [f"ci-deployer/{key[-4:]}"]
    assert "120 days old" in issues[0].message


def test_inactive_keys_are_ignored(aws, monkeypatch):
    key = _user_with_key(aws, "old-bot")
    aws.client("iam", region_name=REGION).update_access_key(
        UserName="old-bot", AccessKeyId=key, Status="Inactive"
    )
    monkeypatch.setattr(iam_checks, "_now", _later(400))
    assert list(iam_checks.old_access_keys(aws, REGION)) == []
    assert list(iam_checks.unused_access_keys(aws, REGION)) == []


def test_never_used_key(aws, monkeypatch):
    key = _user_with_key(aws, "report-bot")
    assert list(iam_checks.unused_access_keys(aws, REGION)) == []

    monkeypatch.setattr(iam_checks, "_now", _later(95))
    issues = list(iam_checks.unused_access_keys(aws, REGION))
    assert [i.resource for i in issues] == [f"report-bot/{key[-4:]}"]
    assert "never used" in issues[0].message


def test_console_user_without_mfa(aws):
    iam = aws.client("iam", region_name=REGION)
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Not-a-real-pw-123!")
    iam.create_user(UserName="ci-bot")
    iam.create_access_key(UserName="ci-bot")

    issues = list(iam_checks.users_without_mfa(aws, REGION))
    assert [i.resource for i in issues] == ["alice"]


def test_console_user_with_mfa_passes(aws):
    iam = aws.client("iam", region_name=REGION)
    iam.create_user(UserName="bob")
    iam.create_login_profile(UserName="bob", Password="Not-a-real-pw-123!")
    device = iam.create_virtual_mfa_device(VirtualMFADeviceName="bob")["VirtualMFADevice"]
    iam.enable_mfa_device(
        UserName="bob",
        SerialNumber=device["SerialNumber"],
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    assert list(iam_checks.users_without_mfa(aws, REGION)) == []


def test_inactive_user_with_console_access(aws, monkeypatch):
    iam = aws.client("iam", region_name=REGION)
    iam.create_user(UserName="former-employee")
    iam.create_login_profile(UserName="former-employee", Password="Not-a-real-pw-123!")
    iam.create_user(UserName="no-access")
    assert list(iam_checks.inactive_users(aws, REGION)) == []

    monkeypatch.setattr(iam_checks, "_now", _later(100))
    issues = list(iam_checks.inactive_users(aws, REGION))
    assert [i.resource for i in issues] == ["former-employee"]
    assert "never used it in 100 days" in issues[0].message


def test_inactive_user_uses_latest_activity(aws, monkeypatch):
    now = dt.datetime.now(dt.timezone.utc)
    users = [
        {
            "UserName": "ops",
            "CreateDate": now - dt.timedelta(days=400),
            "PasswordLastUsed": now - dt.timedelta(days=200),
        },
        {
            "UserName": "dev",
            "CreateDate": now - dt.timedelta(days=400),
            "PasswordLastUsed": now - dt.timedelta(days=5),
        },
    ]

    class FakeIam:
        class exceptions:
            NoSuchEntityException = KeyError

        def get_paginator(self, _):
            return type("P", (), {"paginate": lambda self: [{"Users": users}]})()

        def get_login_profile(self, UserName):
            return {}

        def list_access_keys(self, UserName):
            return {"AccessKeyMetadata": []}

    class FakeSession:
        def client(self, *_args, **_kwargs):
            return FakeIam()

    issues = list(iam_checks.inactive_users(FakeSession(), REGION))
    assert [i.resource for i in issues] == ["ops"]
    assert "200 days" in issues[0].message
