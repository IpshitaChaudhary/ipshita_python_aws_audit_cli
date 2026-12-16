"""AWS Budgets checks (account-wide, run once per scan)."""

from __future__ import annotations

from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

BUDGETS_REGION = "us-east-1"  # the Budgets API is served from one region


@check(
    "budgets.none-configured",
    "The account has at least one AWS Budget",
    Severity.MEDIUM,
    scope="global",
)
def no_budgets(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Without a budget the first sign of a runaway service is the monthly invoice.

    A budget created in an organization's management account can cover a member
    account through a linked-account filter; from the member account it is not
    visible, so check the management account too before acting on this.
    """
    account = session.client("sts", region_name=region).get_caller_identity()["Account"]
    budgets = session.client("budgets", region_name=BUDGETS_REGION)
    for page in budgets.get_paginator("describe_budgets").paginate(AccountId=account):
        if page.get("Budgets"):
            return
    yield Issue(
        account,
        "no AWS Budget exists; a runaway service shows up only on the monthly invoice. "
        "Add a daily or monthly cost budget with an email alert",
    )
