"""CloudFront checks."""

from __future__ import annotations

from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# What each OriginProtocolPolicy means for the CloudFront -> origin hop.
_PLAIN_HTTP = {
    "http-only": "always over plain HTTP",
    "match-viewer": "over plain HTTP whenever the visitor uses HTTP",
}


@check(
    "cloudfront.origin-not-https",
    "CloudFront talks to custom origins over HTTPS",
    Severity.MEDIUM,
    scope="global",
)
def origin_not_https(session: boto3.Session, region: str) -> Iterator[Issue]:
    """HTTPS to the visitor does not mean HTTPS to the origin.

    With a custom origin set to http-only (or match-viewer), pages, cookies and
    form posts travel unencrypted between CloudFront and the server, even though
    the browser shows a padlock. S3 origins are not affected.
    """
    cf = session.client("cloudfront", region_name="us-east-1")  # global service
    for page in cf.get_paginator("list_distributions").paginate():
        for dist in (page.get("DistributionList") or {}).get("Items") or []:
            weak = []
            for origin in dist["Origins"]["Items"]:
                policy = (origin.get("CustomOriginConfig") or {}).get("OriginProtocolPolicy")
                if policy in _PLAIN_HTTP:
                    weak.append(f"{origin['DomainName']} ({_PLAIN_HTTP[policy]})")
            if not weak:
                continue
            aliases = (dist.get("Aliases") or {}).get("Items") or []
            label = f"{dist['Id']} ({aliases[0]})" if aliases else dist["Id"]
            yield Issue(
                label,
                f"origin traffic is not encrypted: {'; '.join(weak)}",
            )


@check(
    "cloudfront.viewer-http-allowed",
    "CloudFront redirects visitors from HTTP to HTTPS",
    Severity.MEDIUM,
    scope="global",
)
def viewer_http_allowed(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Cache behaviors that serve pages over plain HTTP.

    With ViewerProtocolPolicy allow-all, a visitor who types the domain without
    https:// (or follows an old http:// link) gets the page unencrypted instead
    of being redirected. Each behavior has its own policy, so one path added
    later can be open even when the default behavior is fine.
    """
    cf = session.client("cloudfront", region_name="us-east-1")  # global service
    for page in cf.get_paginator("list_distributions").paginate():
        for dist in (page.get("DistributionList") or {}).get("Items") or []:
            open_paths = []
            if dist["DefaultCacheBehavior"].get("ViewerProtocolPolicy") == "allow-all":
                open_paths.append("default (*)")
            for behavior in (dist.get("CacheBehaviors") or {}).get("Items") or []:
                if behavior.get("ViewerProtocolPolicy") == "allow-all":
                    open_paths.append(behavior["PathPattern"])
            if not open_paths:
                continue
            aliases = (dist.get("Aliases") or {}).get("Items") or []
            label = f"{dist['Id']} ({aliases[0]})" if aliases else dist["Id"]
            yield Issue(label, f"plain HTTP allowed for: {', '.join(open_paths)}")


@check(
    "cloudfront.logging-disabled",
    "CloudFront distributions keep access logs",
    Severity.LOW,
    scope="global",
)
def logging_disabled(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Distributions with standard (legacy) access logging switched off.

    Without access logs there is no record of who requested what, which status
    codes were served or which bots hit the site, so an incident or a traffic
    spike cannot be investigated afterwards. The list API does not return the
    logging block, so each distribution's config is read. Distributions that
    use only the newer log delivery to CloudWatch, Firehose or S3 are reported
    too, because that setting is not visible through this API.
    """
    cf = session.client("cloudfront", region_name="us-east-1")  # global service
    for page in cf.get_paginator("list_distributions").paginate():
        for dist in (page.get("DistributionList") or {}).get("Items") or []:
            config = cf.get_distribution_config(Id=dist["Id"])["DistributionConfig"]
            if (config.get("Logging") or {}).get("Enabled"):
                continue
            aliases = (dist.get("Aliases") or {}).get("Items") or []
            label = f"{dist['Id']} ({aliases[0]})" if aliases else dist["Id"]
            yield Issue(label, "standard access logging is off")


# Lambda@Edge origin events may run for up to 30 s; viewer events are capped at 5 s,
# so a short timeout only hurts on the origin side.
_ORIGIN_EVENTS = {"origin-request", "origin-response"}
_DEFAULT_EDGE_TIMEOUT = 3


@check(
    "cloudfront.lambda-edge-short-timeout",
    "Lambda@Edge origin functions have room to finish",
    Severity.LOW,
    scope="global",
)
def lambda_edge_short_timeout(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Origin-side Lambda@Edge functions still on the 3 second default timeout.

    Functions attached to origin-request or origin-response may run for up to
    30 seconds, but a new function gets 3. When such a function calls another
    service or waits on a slow origin, the timeout shows up to visitors as a
    502 or 503 from CloudFront, and the function's logs sit in the region
    closest to the visitor, which makes it hard to trace.
    """
    cf = session.client("cloudfront", region_name="us-east-1")  # global service
    fn = session.client("lambda", region_name="us-east-1")  # Lambda@Edge lives here
    timeouts: dict[str, int | None] = {}

    def timeout_of(arn: str) -> int | None:
        if arn not in timeouts:
            try:
                timeouts[arn] = fn.get_function_configuration(FunctionName=arn)["Timeout"]
            except Exception:  # deleted version or no access: nothing to report
                timeouts[arn] = None
        return timeouts[arn]

    for page in cf.get_paginator("list_distributions").paginate():
        for dist in (page.get("DistributionList") or {}).get("Items") or []:
            behaviors = [("default (*)", dist["DefaultCacheBehavior"])]
            behaviors += [
                (b["PathPattern"], b) for b in (dist.get("CacheBehaviors") or {}).get("Items") or []
            ]
            found: dict[tuple[str, str], list[str]] = {}
            for path, behavior in behaviors:
                assoc = (behavior.get("LambdaFunctionAssociations") or {}).get("Items") or []
                for item in assoc:
                    if item["EventType"] not in _ORIGIN_EVENTS:
                        continue
                    seconds = timeout_of(item["LambdaFunctionARN"])
                    if seconds is not None and seconds <= _DEFAULT_EDGE_TIMEOUT:
                        found.setdefault((item["LambdaFunctionARN"], item["EventType"]), []).append(
                            path
                        )
            if not found:
                continue
            aliases = (dist.get("Aliases") or {}).get("Items") or []
            label = f"{dist['Id']} ({aliases[0]})" if aliases else dist["Id"]
            parts = [
                f"{event} function {arn.split(':')[6]} has a {timeouts[arn]}s timeout "
                f"(limit 30s) on {', '.join(paths)}"
                for (arn, event), paths in found.items()
            ]
            yield Issue(label, "; ".join(parts))
