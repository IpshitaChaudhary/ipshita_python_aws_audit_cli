"""App Runner checks."""

from __future__ import annotations

from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check


@check(
    "apprunner.single-instance",
    "App Runner services keep at least two instances",
    Severity.MEDIUM,
)
def single_instance(session: boto3.Session, region: str) -> Iterator[Issue]:
    """RUNNING services whose scaling configuration keeps a minimum of one instance.

    App Runner keeps the configured minimum of instances provisioned. With a
    minimum of one, an instance that fails (an AWS-side stop, a crash) leaves the
    service with nothing to answer requests until its replacement is up, and every
    request in that gap is a 503. The default scaling configuration has a minimum
    of one, so a service nobody tuned is affected. A minimum of two survives
    losing one instance. Paused services and ones still being created or deleted
    are skipped.
    """
    apprunner = session.client("apprunner", region_name=region)
    sizes: dict[str, tuple[int, int]] = {}  # configuration ARN -> (min size, max size)
    summaries = [
        s
        for page in apprunner.get_paginator("list_services").paginate()
        for s in page["ServiceSummaryList"]
        if s.get("Status") == "RUNNING"
    ]
    for summary in sorted(summaries, key=lambda s: s["ServiceName"]):
        service = apprunner.describe_service(ServiceArn=summary["ServiceArn"])["Service"]
        config_arn = (service.get("AutoScalingConfigurationSummary") or {}).get(
            "AutoScalingConfigurationArn"
        )
        if not config_arn:
            continue
        if config_arn not in sizes:
            config = apprunner.describe_auto_scaling_configuration(
                AutoScalingConfigurationArn=config_arn
            )["AutoScalingConfiguration"]
            sizes[config_arn] = (config["MinSize"], config["MaxSize"])
        min_size, max_size = sizes[config_arn]
        if min_size >= 2:
            continue
        name = summary["ServiceName"]
        limit = " and it can never grow past one instance" if max_size < 2 else ""
        yield Issue(
            f"apprunner/{name}",
            f"scaling keeps a minimum of {min_size} instance(s){limit}; if that instance fails "
            "the service is down until its replacement is up; set the minimum to 2 or more",
        )
