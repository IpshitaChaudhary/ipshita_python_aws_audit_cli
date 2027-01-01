import datetime as dt
import json

from conftest import REGION

from aws_audit.checks import iam as iam_checks
from aws_audit.models import Severity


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


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
IAM_FULL = "arn:aws:iam::aws:policy/IAMFullAccess"
READ_ONLY = "arn:aws:iam::aws:policy/ReadOnlyAccess"


def test_admin_user_with_access_key_is_critical(aws_managed_policies):
    aws = aws_managed_policies
    iam = aws.client("iam", region_name=REGION)
    _user_with_key(aws, "tracker-bot")
    iam.attach_user_policy(UserName="tracker-bot", PolicyArn=IAM_FULL)
    iam.create_user(UserName="auditor")
    iam.attach_user_policy(UserName="auditor", PolicyArn=READ_ONLY)

    issues = list(iam_checks.users_with_admin_access(aws, REGION))
    assert [(i.resource, i.severity) for i in issues] == [("tracker-bot", Severity.CRITICAL)]
    assert "IAMFullAccess attached" in issues[0].message


def test_admin_via_group_and_inline(aws_managed_policies):
    aws = aws_managed_policies
    iam = aws.client("iam", region_name=REGION)
    iam.create_group(GroupName="admins")
    iam.attach_group_policy(GroupName="admins", PolicyArn=ADMIN)
    iam.create_user(UserName="carol")
    iam.add_user_to_group(GroupName="admins", UserName="carol")
    iam.create_user(UserName="dave")
    iam.put_user_policy(
        UserName="dave",
        PolicyName="everything",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )

    issues = {i.resource: i for i in iam_checks.users_with_admin_access(aws, REGION)}
    assert set(issues) == {"carol", "dave"}
    assert issues["carol"].severity is None
    assert "AdministratorAccess via group admins" in issues["carol"].message
    assert "inline policy everything" in issues["dave"].message


def test_admin_through_a_groups_inline_policy(aws):
    iam = aws.client("iam", region_name=REGION)
    iam.create_group(GroupName="ops")
    iam.put_group_policy(
        GroupName="ops",
        PolicyName="everything",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
            }
        ),
    )
    iam.create_user(UserName="frank")
    iam.add_user_to_group(GroupName="ops", UserName="frank")

    issues = list(iam_checks.users_with_admin_access(aws, REGION))
    assert [i.resource for i in issues] == ["frank"]
    assert "inline policy everything via group ops" in issues[0].message


def test_write_actions_reads_a_single_statement_and_skips_deny():
    # IAM accepts "Statement" as one object instead of a list
    single = {"Statement": {"Effect": "Allow", "Action": "s3:PutObject", "Resource": "*"}}
    deny = {"Statement": [{"Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "*"}]}
    assert iam_checks._write_actions(single) == ["s3:PutObject"]
    assert iam_checks._write_actions(deny) == []


def test_grants_admin_ignores_scoped_and_deny():
    scoped = {
        "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::1:role/x"}]
    }
    deny = {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}
    iam_all = {
        "Statement": [{"Effect": "Allow", "Action": ["s3:Get*", "iam:*"], "Resource": ["*"]}]
    }
    assert not iam_checks._grants_admin(scoped)
    assert not iam_checks._grants_admin(deny)
    assert iam_checks._grants_admin(iam_all)


def test_looks_read_only_by_name():
    for name in ("developer-readonly", "Dev-ReadOnly-extra", "tech-view", "log-viewers", "audit"):
        assert iam_checks._looks_read_only(name), name
    for name in ("admins", "reviewers", "preview-team", "developer-tech"):
        assert not iam_checks._looks_read_only(name), name


def test_readonly_group_with_readwrite_policy(aws_managed_policies):
    aws = aws_managed_policies
    iam = aws.client("iam", region_name=REGION)
    iam.create_group(GroupName="developer-readonly")
    iam.attach_group_policy(
        GroupName="developer-readonly",
        PolicyArn="arn:aws:iam::aws:policy/SecretsManagerReadWrite",
    )
    iam.attach_group_policy(GroupName="developer-readonly", PolicyArn=READ_ONLY)
    iam.create_user(UserName="erin")
    iam.add_user_to_group(GroupName="developer-readonly", UserName="erin")

    issues = list(iam_checks.readonly_groups_with_write(aws, REGION))
    assert [i.resource for i in issues] == ["developer-readonly"]
    assert "SecretsManagerReadWrite" in issues[0].message
    assert "ReadOnlyAccess" not in issues[0].message
    assert "1 member)" in issues[0].message


def test_readonly_group_inline_write_and_self_service(aws):
    iam = aws.client("iam", region_name=REGION)
    iam.create_group(GroupName="log-viewers")
    iam.put_group_policy(
        GroupName="log-viewers",
        PolicyName="clear-logs",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "logs:DeleteLogGroup", "Resource": "*"}
                ],
            }
        ),
    )
    iam.create_group(GroupName="tech-view")
    iam.put_group_policy(
        GroupName="tech-view",
        PolicyName="own-keys",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["iam:CreateAccessKey", "iam:DeleteAccessKey"],
                        "Resource": "arn:aws:iam::*:user/${aws:username}",
                    },
                    {"Effect": "Allow", "Action": "logs:Get*", "Resource": "*"},
                ],
            }
        ),
    )

    issues = list(iam_checks.readonly_groups_with_write(aws, REGION))
    assert [i.resource for i in issues] == ["log-viewers"]
    assert "inline policy clear-logs" in issues[0].message
    assert "0 members" in issues[0].message


def test_write_group_not_named_read_only_is_ignored(aws_managed_policies):
    aws = aws_managed_policies
    iam = aws.client("iam", region_name=REGION)
    iam.create_group(GroupName="deployers")
    iam.attach_group_policy(
        GroupName="deployers",
        PolicyArn="arn:aws:iam::aws:policy/SecretsManagerReadWrite",
    )
    assert list(iam_checks.readonly_groups_with_write(aws, REGION)) == []


READ_DOC = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}],
    }
)


def _policy(iam, name):
    return iam.create_policy(PolicyName=name, PolicyDocument=READ_DOC)["Policy"]["Arn"]


def test_direct_policies_are_flagged_and_group_policies_are_not(aws):
    iam = aws.client("iam", region_name=REGION)
    iam.create_group(GroupName="readers")
    iam.attach_group_policy(GroupName="readers", PolicyArn=_policy(iam, "group-read"))
    for name in ("via-group", "nothing", "direct", "inline-only"):
        iam.create_user(UserName=name)
    iam.add_user_to_group(GroupName="readers", UserName="via-group")
    iam.attach_user_policy(UserName="direct", PolicyArn=_policy(iam, "direct-read"))
    iam.put_user_policy(UserName="inline-only", PolicyName="mine", PolicyDocument=READ_DOC)

    issues = {i.resource: i for i in iam_checks.users_with_direct_policies(aws, REGION)}

    assert sorted(issues) == ["direct", "inline-only"]
    assert "1 policy attached directly (direct-read)" in issues["direct"].message
    assert "(mine (inline))" in issues["inline-only"].message
    assert "put them in a group" in issues["direct"].message


def test_direct_policies_list_is_shortened_and_counts_both_kinds(aws):
    iam = aws.client("iam", region_name=REGION)
    iam.create_user(UserName="busy")
    for n in ("a", "b", "c"):
        iam.attach_user_policy(UserName="busy", PolicyArn=_policy(iam, f"p-{n}"))
    iam.put_user_policy(UserName="busy", PolicyName="x", PolicyDocument=READ_DOC)

    (issue,) = iam_checks.users_with_direct_policies(aws, REGION)

    assert "4 policies attached directly (p-a, p-b, p-c, +1 more)" in issue.message


def test_no_users_for_direct_policy_check(aws):
    assert list(iam_checks.users_with_direct_policies(aws, REGION)) == []
