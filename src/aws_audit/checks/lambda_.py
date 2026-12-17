"""Lambda checks."""

from __future__ import annotations

from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# Runtimes AWS has deprecated (no more security patches). Source: the Lambda
# "Runtime deprecation policy" table. Keep this list sorted; extend it when
# AWS announces new deprecations.
DEPRECATED_RUNTIMES = frozenset(
    {
        "dotnet6",
        "dotnetcore3.1",
        "go1.x",
        "java8",
        "nodejs12.x",
        "nodejs14.x",
        "nodejs16.x",
        "nodejs18.x",
        "provided",
        "python3.7",
        "python3.8",
        "ruby2.7",
        "ruby3.2",
    }
)


def _functions(session: boto3.Session, region: str) -> Iterator[dict]:
    client = session.client("lambda", region_name=region)
    for page in client.get_paginator("list_functions").paginate():
        yield from page["Functions"]


@check("lambda.deprecated-runtime", "Lambda functions use a supported runtime", Severity.MEDIUM)
def deprecated_runtime(session: boto3.Session, region: str) -> Iterator[Issue]:
    for fn in _functions(session, region):
        runtime = fn.get("Runtime")  # container-image functions have no Runtime
        if runtime in DEPRECATED_RUNTIMES:
            yield Issue(
                fn["FunctionName"],
                f"runtime {runtime} is deprecated and no longer gets security patches",
            )


@check("lambda.public-url", "Lambda function URLs require IAM auth", Severity.HIGH)
def public_url(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Checks the function's own URL and the URL of every alias."""
    client = session.client("lambda", region_name=region)
    for fn in _functions(session, region):
        name = fn["FunctionName"]
        qualifiers: list[str | None] = [None]
        for page in client.get_paginator("list_aliases").paginate(FunctionName=name):
            qualifiers += [a["Name"] for a in page["Aliases"]]
        for qualifier in qualifiers:
            kwargs = {"FunctionName": name}
            if qualifier:
                kwargs["Qualifier"] = qualifier
            try:
                url = client.get_function_url_config(**kwargs)
            except client.exceptions.ResourceNotFoundException:
                continue  # no URL on this function or alias
            if url.get("AuthType") == "NONE":
                yield Issue(
                    f"{name}:{qualifier}" if qualifier else name,
                    f"function URL {url['FunctionUrl']} has AuthType NONE: anyone on the "
                    "internet can invoke it",
                )


@check(
    "lambda.sqs-trigger-no-max-concurrency",
    "Lambda SQS triggers cap how many invocations run at once",
    Severity.MEDIUM,
)
def sqs_trigger_no_max_concurrency(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Enabled SQS triggers without a maximum concurrency.

    Lambda adds pollers as a queue backs up, so a large backlog (a retry
    storm, a re-enabled trigger, a bulk import) can run hundreds of copies
    of the function at once. Whatever the function calls downstream gets
    that whole burst: an identity provider, a payment gateway or a database
    sees the load, throttles, and the failed messages go back on the queue
    for another round. The trigger's own maximum concurrency (minimum 2)
    is the limit that keeps this bounded. Triggers that are disabled are
    skipped.
    """
    client = session.client("lambda", region_name=region)
    mappings = [
        m
        for page in client.get_paginator("list_event_source_mappings").paginate()
        for m in page["EventSourceMappings"]
    ]
    for m in sorted(mappings, key=lambda m: m["UUID"]):
        source = m.get("EventSourceArn", "")
        if source.split(":")[2:3] != ["sqs"]:
            continue
        if m.get("State") in ("Disabled", "Disabling"):
            continue
        if (m.get("ScalingConfig") or {}).get("MaximumConcurrency"):
            continue
        function = m["FunctionArn"].split(":function:", 1)[-1]
        queue = source.rsplit(":", 1)[-1]
        yield Issue(
            function,
            f"trigger from queue {queue} has no maximum concurrency; a backlog can scale "
            "the function up until whatever it calls downstream is overwhelmed",
        )
