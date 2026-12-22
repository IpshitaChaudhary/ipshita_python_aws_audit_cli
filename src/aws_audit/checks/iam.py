"""IAM checks (account-wide, run once per scan)."""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

KEY_MAX_AGE_DAYS = 90
KEY_UNUSED_DAYS = 90
USER_INACTIVE_DAYS = 90


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


@check("iam.root-mfa", "The root user has MFA enabled", Severity.CRITICAL, scope="global")
def root_mfa(session: boto3.Session, region: str) -> Iterator[Issue]:
    summary = session.client("iam", region_name=region).get_account_summary()["SummaryMap"]
    if not summary.get("AccountMFAEnabled"):
        yield Issue("root", "the root user has no MFA; anyone with the password owns the account")


def _active_keys(iam) -> Iterator[tuple[str, dict]]:
    for page in iam.get_paginator("list_users").paginate():
        for user in page["Users"]:
            keys = iam.list_access_keys(UserName=user["UserName"])["AccessKeyMetadata"]
            for key in keys:
                if key["Status"] == "Active":
                    yield user["UserName"], key


@check(
    "iam.access-key-old",
    f"Active access keys are rotated within {KEY_MAX_AGE_DAYS} days",
    Severity.MEDIUM,
    scope="global",
)
def old_access_keys(session: boto3.Session, region: str) -> Iterator[Issue]:
    iam = session.client("iam", region_name=region)
    for user, key in _active_keys(iam):
        age = (_now() - key["CreateDate"]).days
        if age > KEY_MAX_AGE_DAYS:
            yield Issue(
                f"{user}/{key['AccessKeyId'][-4:]}",
                f"active access key is {age} days old (limit {KEY_MAX_AGE_DAYS}); rotate it",
            )


@check(
    "iam.access-key-unused",
    f"Active access keys were used in the last {KEY_UNUSED_DAYS} days",
    Severity.MEDIUM,
    scope="global",
)
def unused_access_keys(session: boto3.Session, region: str) -> Iterator[Issue]:
    iam = session.client("iam", region_name=region)
    for user, key in _active_keys(iam):
        last = iam.get_access_key_last_used(AccessKeyId=key["AccessKeyId"])["AccessKeyLastUsed"]
        used = last.get("LastUsedDate")
        if used is None:
            age = (_now() - key["CreateDate"]).days
            if age > KEY_UNUSED_DAYS:
                yield Issue(
                    f"{user}/{key['AccessKeyId'][-4:]}",
                    f"active access key never used in {age} days; deactivate or delete it",
                )
        elif (idle := (_now() - used).days) > KEY_UNUSED_DAYS:
            yield Issue(
                f"{user}/{key['AccessKeyId'][-4:]}",
                f"active access key last used {idle} days ago; deactivate or delete it",
            )


def _users(iam) -> Iterator[dict]:
    for page in iam.get_paginator("list_users").paginate():
        yield from page["Users"]


def _has_console_password(iam, user_name: str) -> bool:
    try:
        iam.get_login_profile(UserName=user_name)
    except iam.exceptions.NoSuchEntityException:
        return False
    return True


@check(
    "iam.user-no-mfa",
    "IAM users who can sign in to the console have MFA",
    Severity.HIGH,
    scope="global",
)
def users_without_mfa(session: boto3.Session, region: str) -> Iterator[Issue]:
    iam = session.client("iam", region_name=region)
    for user in _users(iam):
        name = user["UserName"]
        if not _has_console_password(iam, name):
            continue
        if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
            yield Issue(
                name,
                "console password set but no MFA device; a leaked password is enough to sign in",
            )


@check(
    "iam.user-inactive",
    f"IAM users with console or key access were active in the last {USER_INACTIVE_DAYS} days",
    Severity.MEDIUM,
    scope="global",
)
def inactive_users(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Leftover access: someone left, the user stayed.

    Activity is the latest console sign-in or access-key use. Users with neither a
    console password nor an active key cannot sign in, so they are skipped.
    """
    iam = session.client("iam", region_name=region)
    for user in _users(iam):
        name = user["UserName"]
        console = _has_console_password(iam, name)
        keys = [
            k
            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
            if k["Status"] == "Active"
        ]
        if not console and not keys:
            continue
        seen = [user.get("PasswordLastUsed")] + [
            iam.get_access_key_last_used(AccessKeyId=k["AccessKeyId"])["AccessKeyLastUsed"].get(
                "LastUsedDate"
            )
            for k in keys
        ]
        seen = [d for d in seen if d]
        if seen:
            idle = (_now() - max(seen)).days
            if idle > USER_INACTIVE_DAYS:
                yield Issue(
                    name,
                    f"no console sign-in or key use for {idle} days; "
                    "if the person or job is gone, remove the access",
                )
        elif (age := (_now() - user["CreateDate"]).days) > USER_INACTIVE_DAYS:
            yield Issue(name, f"has console or key access but never used it in {age} days")


ADMIN_MANAGED_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess": "AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess": "IAMFullAccess",
}


def _grants_admin(document: dict) -> bool:
    """True if a policy allows every action, or every IAM action, on every resource."""
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        actions = st.get("Action", [])
        resources = st.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if "*" in resources and any(a in ("*", "iam:*") for a in actions):
            return True
    return False


def _admin_grants(iam, user_name: str) -> list[str]:
    found = [
        f"{ADMIN_MANAGED_POLICIES[p['PolicyArn']]} attached"
        for p in iam.list_attached_user_policies(UserName=user_name)["AttachedPolicies"]
        if p["PolicyArn"] in ADMIN_MANAGED_POLICIES
    ]
    for policy in iam.list_user_policies(UserName=user_name)["PolicyNames"]:
        doc = iam.get_user_policy(UserName=user_name, PolicyName=policy)["PolicyDocument"]
        if _grants_admin(doc):
            found.append(f"inline policy {policy}")
    for group in iam.list_groups_for_user(UserName=user_name)["Groups"]:
        gname = group["GroupName"]
        for p in iam.list_attached_group_policies(GroupName=gname)["AttachedPolicies"]:
            if p["PolicyArn"] in ADMIN_MANAGED_POLICIES:
                found.append(f"{ADMIN_MANAGED_POLICIES[p['PolicyArn']]} via group {gname}")
        for policy in iam.list_group_policies(GroupName=gname)["PolicyNames"]:
            doc = iam.get_group_policy(GroupName=gname, PolicyName=policy)["PolicyDocument"]
            if _grants_admin(doc):
                found.append(f"inline policy {policy} via group {gname}")
    return found


@check(
    "iam.user-admin-access",
    "IAM users do not hold admin or IAM-write access directly",
    Severity.HIGH,
    scope="global",
)
def users_with_admin_access(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Admin on a user is a standing credential; prefer roles assumed with MFA.

    Worst case is critical: a user with an active access key and the power to
    change IAM, because one leaked key can create new admins.
    """
    iam = session.client("iam", region_name=region)
    for user in _users(iam):
        name = user["UserName"]
        grants = _admin_grants(iam, name)
        if not grants:
            continue
        has_key = any(
            k["Status"] == "Active"
            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]
        )
        if has_key:
            yield Issue(
                name,
                f"active access key with admin/IAM-write access ({'; '.join(grants)}); "
                "a leaked key can create new admins",
                Severity.CRITICAL,
            )
        else:
            yield Issue(name, f"admin/IAM-write access on the user ({'; '.join(grants)})")


@check(
    "iam.user-direct-policy",
    "IAM users get their permissions from groups, not directly",
    Severity.LOW,
    scope="global",
)
def users_with_direct_policies(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Policies attached straight to a user, instead of to a group the user belongs to.

    A direct attachment is access that follows the person, not the role. It is
    invisible when you review the groups, it is easy to forget when the person
    changes teams or leaves, and it is how a user ends up with more than the group
    they sit in would give. In an account whose groups are empty, this is the
    sign that access is not managed through them at all. Both managed policies
    and inline policies count.
    """
    iam = session.client("iam", region_name=region)
    for user in _users(iam):
        name = user["UserName"]
        attached = [
            p["PolicyName"]
            for page in iam.get_paginator("list_attached_user_policies").paginate(UserName=name)
            for p in page["AttachedPolicies"]
        ]
        inline = [
            f"{n} (inline)"
            for page in iam.get_paginator("list_user_policies").paginate(UserName=name)
            for n in page["PolicyNames"]
        ]
        policies = sorted(attached) + sorted(inline)
        if not policies:
            continue
        shown = ", ".join(policies[:3]) + (
            f", +{len(policies) - 3} more" if len(policies) > 3 else ""
        )
        yield Issue(
            name,
            f"{len(policies)} polic{'y' if len(policies) == 1 else 'ies'} attached directly "
            f"({shown}); put them in a group so access follows the role, not the person",
        )


READONLY_NAME_TOKENS = {"view", "viewer", "viewers", "viewonly", "auditor", "auditors", "audit"}
WRITE_POLICY_NAME = re.compile(r"FullAccess|ReadWrite|PowerUser|Administrator", re.IGNORECASE)
WRITE_ACTION_VERBS = (
    "Put", "Create", "Delete", "Update", "Modify", "Attach", "Detach", "Terminate", "Run",
    "Start", "Stop", "Invoke", "Write", "Set", "Remove", "Reboot", "Execute", "Add",
    "Associate", "Disassociate", "Register", "Deregister", "Restore", "Reset", "Enable",
    "Disable", "Send", "Publish",
)  # fmt: skip


def _looks_read_only(group_name: str) -> bool:
    """Names such as developer-readonly, tech-view or log-viewers promise no write access."""
    lowered = group_name.lower()
    if re.search(r"read[-_ ]?only", lowered):
        return True
    return bool(set(re.split(r"[-_. ]+", lowered)) & READONLY_NAME_TOKENS)


def _write_actions(document: dict) -> list[str]:
    """Write-capable actions allowed by a policy document (self-service statements skipped)."""
    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    found: list[str] = []
    for st in statements:
        if st.get("Effect") != "Allow":
            continue
        resources = st.get("Resource", [])
        resources = [resources] if isinstance(resources, str) else resources
        if resources and all("${aws:username}" in r for r in resources):
            continue  # a user managing only their own keys or password
        actions = st.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        for action in actions:
            name = action.split(":", 1)[-1]
            if action == "*" or name == "*" or name.startswith(WRITE_ACTION_VERBS):
                found.append(action)
    return found


@check(
    "iam.readonly-group-has-write",
    "Groups named read-only do not grant write access",
    Severity.HIGH,
    scope="global",
)
def readonly_groups_with_write(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A group called `*-readonly` gets handed out without a second look.

    If it also carries a FullAccess or ReadWrite policy, everyone in it can change
    resources (or read and rewrite secrets) while the name says they cannot.
    """
    iam = session.client("iam", region_name=region)
    for page in iam.get_paginator("list_groups").paginate():
        for group in page["Groups"]:
            name = group["GroupName"]
            if not _looks_read_only(name):
                continue
            grants = [
                p["PolicyName"]
                for p in iam.list_attached_group_policies(GroupName=name)["AttachedPolicies"]
                if WRITE_POLICY_NAME.search(p["PolicyName"])
            ]
            for policy in iam.list_group_policies(GroupName=name)["PolicyNames"]:
                doc = iam.get_group_policy(GroupName=name, PolicyName=policy)["PolicyDocument"]
                if _write_actions(doc):
                    grants.append(f"inline policy {policy}")
            if grants:
                members = len(iam.get_group(GroupName=name)["Users"])
                yield Issue(
                    name,
                    f"named read-only but grants write: {', '.join(grants)} "
                    f"({members} member{'s' if members != 1 else ''}); "
                    "move the write policy to a separate group",
                )
