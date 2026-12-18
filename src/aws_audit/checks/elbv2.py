"""Application Load Balancer checks."""

from __future__ import annotations

from collections.abc import Iterator

import boto3
from botocore.exceptions import ClientError

from aws_audit.models import Issue, Severity
from aws_audit.registry import check


def _is_https_redirect(action: dict) -> bool:
    return action.get("Type") == "redirect" and (
        action.get("RedirectConfig", {}).get("Protocol") == "HTTPS"
    )


@check("elbv2.http-not-redirected", "ALB HTTP listeners redirect to HTTPS", Severity.MEDIUM)
def http_not_redirected(session: boto3.Session, region: str) -> Iterator[Issue]:
    """An HTTP listener should only redirect; anything else serves traffic unencrypted.

    Only the default action is checked: a listener whose default is a redirect
    but whose rules forward some paths over HTTP is not caught.
    """
    elb = session.client("elbv2", region_name=region)
    for page in elb.get_paginator("describe_load_balancers").paginate():
        for lb in page["LoadBalancers"]:
            if lb.get("Type") != "application":
                continue
            listeners = elb.describe_listeners(LoadBalancerArn=lb["LoadBalancerArn"])
            for listener in listeners["Listeners"]:
                if listener["Protocol"] != "HTTP":
                    continue
                if not any(_is_https_redirect(a) for a in listener["DefaultActions"]):
                    yield Issue(
                        f"{lb['LoadBalancerName']}:{listener['Port']}",
                        f"HTTP listener on port {listener['Port']} serves traffic instead of "
                        "redirecting to HTTPS",
                    )


@check(
    "elbv2.no-targets",
    "Load balancers have something registered behind them",
    Severity.LOW,
)
def load_balancers_without_targets(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A load balancer bills every hour, whether or not it serves anyone.

    Typical leftovers: the old stack after a migration, with its scaling group
    at 0/0/0, or a service that was scaled to zero and forgotten. Flags a load
    balancer when it has target groups but none of them has a registered target,
    or when it has neither target groups nor listeners. A balancer that only has
    redirect or fixed-response listeners (no target groups) is a legitimate
    design and is left alone.
    """
    elb = session.client("elbv2", region_name=region)
    for page in elb.get_paginator("describe_load_balancers").paginate():
        for lb in page["LoadBalancers"]:
            arn = lb["LoadBalancerArn"]
            try:
                groups = elb.describe_target_groups(LoadBalancerArn=arn)["TargetGroups"]
            except ClientError as exc:
                # moto raises this where AWS returns an empty list for a balancer
                # with no listener pointing at a target group; treat both as "none".
                if exc.response["Error"]["Code"] != "TargetGroupNotFound":
                    raise
                groups = []
            created = lb["CreatedTime"].date().isoformat()
            if not groups:
                if not elb.describe_listeners(LoadBalancerArn=arn)["Listeners"]:
                    yield Issue(
                        lb["LoadBalancerName"],
                        f"{lb['Type']} load balancer has no listeners and no target groups "
                        f"(created {created}); it bills hourly while doing nothing",
                    )
                continue
            registered = any(
                elb.describe_target_health(TargetGroupArn=g["TargetGroupArn"])[
                    "TargetHealthDescriptions"
                ]
                for g in groups
            )
            if not registered:
                yield Issue(
                    lb["LoadBalancerName"],
                    f"{lb['Type']} load balancer has {len(groups)} target group(s) and no "
                    f"registered targets (created {created}); it bills hourly while serving "
                    "nobody",
                )
