"""Savings Plans checks (account-wide, run once per scan)."""

from __future__ import annotations

import datetime as dt
from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

CE_REGION = "us-east-1"  # the Cost Explorer API is served from one region
SAVINGS_PLAN_WINDOW_DAYS = 30
SAVINGS_PLAN_MIN_UTILIZATION = 90.0  # percent of the commitment that should be used


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


PLAN_TYPES = {
    "EC2InstanceSavingsPlans": "EC2 Instance",
    "ComputeSavingsPlans": "Compute",
    "SageMakerSavingsPlans": "SageMaker",
}


def _plan_label(details: dict) -> str:
    """Describe a plan, e.g. `EC2 Instance Savings Plan for t2 in Asia Pacific (Mumbai)`."""
    attrs = details.get("Attributes", {})
    raw = attrs.get("SavingsPlansType", "")
    kind = PLAN_TYPES.get(raw) or raw.removesuffix("SavingsPlans")
    label = f"{kind} Savings Plan".strip()
    if attrs.get("InstanceFamily"):
        label += f" for {attrs['InstanceFamily']}"
    if attrs.get("Region"):
        label += f" in {attrs['Region']}"
    return label


def _days_left(attrs: dict, today: dt.date) -> int:
    """Days until the plan ends (0 when unknown or already over)."""
    try:
        end = dt.date.fromisoformat(attrs["EndDateTime"][:10])
    except (KeyError, TypeError, ValueError):
        return 0
    return max((end - today).days, 0)


@check(
    "savingsplans.low-utilization",
    "Savings Plans are used close to their full commitment",
    Severity.MEDIUM,
    scope="global",
)
def low_utilization(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A Savings Plan bills its hourly commitment whether or not anything uses it.

    An EC2 Instance plan covers only one instance family in one region (any size
    in it). If the servers moved to another family, the commitment keeps being
    charged on top of the on-demand price of the new servers, and it cannot be
    cancelled. Reads the last 30 days of Cost Explorer utilization (one paid API
    call, about $0.01) and flags every plan below 90%.

    In an organization the data sits with the account that pays, so run this
    against the management account; a member account may see nothing and then
    reports nothing. Needs `ce:GetSavingsPlansUtilizationDetails`, which the
    `SecurityAudit` managed policy does not include.
    """
    ce = session.client("ce", region_name=CE_REGION)
    today = _now().date()  # Cost Explorer treats the end date as exclusive
    period = {
        "Start": (today - dt.timedelta(days=SAVINGS_PLAN_WINDOW_DAYS)).isoformat(),
        "End": today.isoformat(),
    }
    token: str | None = None
    while True:
        params = {"TimePeriod": period, **({"NextToken": token} if token else {})}
        page = ce.get_savings_plans_utilization_details(**params)
        for details in page["SavingsPlansUtilizationDetails"]:
            attrs = details.get("Attributes", {})
            if attrs.get("Status", "Active") != "Active":
                continue
            usage = details["Utilization"]
            total = float(usage["TotalCommitment"])
            percent = float(usage["UtilizationPercentage"])
            if total <= 0 or percent >= SAVINGS_PLAN_MIN_UTILIZATION:
                continue
            unused = float(usage["UnusedCommitment"])
            per_day = unused / SAVINGS_PLAN_WINDOW_DAYS
            message = (
                f"{_plan_label(details)} was only {percent:.0f}% used in the last "
                f"{SAVINGS_PLAN_WINDOW_DAYS} days: ${unused:,.0f} of ${total:,.0f} committed "
                f"spend went unused (about ${per_day * 30:,.0f} a month). "
            )
            days_left = _days_left(attrs, today)
            if days_left:
                message += (
                    f"It runs until {today + dt.timedelta(days=days_left)} and cannot be "
                    f"cancelled, so about ${per_day * days_left:,.0f} more goes unused at "
                    "this rate; "
                )
            else:
                message += "It cannot be cancelled; "
            yield Issue(
                details["SavingsPlanArn"].rsplit("/", 1)[-1],
                message + "move matching workloads onto the plan's instance family",
            )
        token = page.get("NextToken")
        if not token:
            return
