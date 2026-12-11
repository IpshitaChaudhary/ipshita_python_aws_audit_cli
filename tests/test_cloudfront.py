import io
import json
import zipfile

from aws_audit.checks.cloudfront import (
    lambda_edge_short_timeout,
    logging_disabled,
    origin_not_https,
    viewer_http_allowed,
)


def _origin(origin_id, domain, policy=None):
    o = {"Id": origin_id, "DomainName": domain}
    if policy:
        o["CustomOriginConfig"] = {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": policy}
    else:
        o["S3OriginConfig"] = {"OriginAccessIdentity": ""}
    return o


def _distribution(cf, ref, origins, aliases=None, viewer="redirect-to-https", behaviors=None):
    cfg = {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": True,
        "Origins": {"Quantity": len(origins), "Items": origins},
        "DefaultCacheBehavior": {
            "TargetOriginId": origins[0]["Id"],
            "ViewerProtocolPolicy": viewer,
            "MinTTL": 0,
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
        },
    }
    if behaviors:
        cfg["CacheBehaviors"] = {
            "Quantity": len(behaviors),
            "Items": [
                {
                    "PathPattern": path,
                    "TargetOriginId": origins[0]["Id"],
                    "ViewerProtocolPolicy": policy,
                    "MinTTL": 0,
                    "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
                }
                for path, policy in behaviors
            ],
        }
    if aliases:
        cfg["Aliases"] = {"Quantity": len(aliases), "Items": aliases}
    return cf.create_distribution(DistributionConfig=cfg)["Distribution"]["Id"]


def test_flags_http_origins_only(aws):
    cf = aws.client("cloudfront", region_name="us-east-1")
    blog = _distribution(
        cf,
        "blog",
        [
            _origin("app", "app.example.com", "https-only"),
            _origin("wp", "wp.example.com", "http-only"),
        ],
    )
    _distribution(cf, "safe", [_origin("app", "app.example.com", "https-only")])
    _distribution(cf, "s3", [_origin("bucket", "assets.s3.amazonaws.com")])
    mv = _distribution(cf, "mv", [_origin("api", "api.example.com", "match-viewer")])

    issues = {i.resource: i.message for i in origin_not_https(aws, "eu-west-1")}
    assert set(issues) == {blog, mv}
    assert (
        issues[blog] == "origin traffic is not encrypted: wp.example.com (always over plain HTTP)"
    )
    assert "whenever the visitor uses HTTP" in issues[mv]


def test_flags_behaviors_that_allow_http(aws):
    cf = aws.client("cloudfront", region_name="us-east-1")
    app = [_origin("app", "app.example.com", "https-only")]
    default_open = _distribution(cf, "old", app, viewer="allow-all")
    path_open = _distribution(
        cf,
        "shop",
        app,
        aliases=["www.example.com"],
        behaviors=[("/press*", "allow-all"), ("/api/*", "https-only")],
    )
    _distribution(cf, "safe", app, behaviors=[("/api/*", "redirect-to-https")])

    issues = {i.resource: i.message for i in viewer_http_allowed(aws, "eu-west-1")}
    assert issues == {
        default_open: "plain HTTP allowed for: default (*)",
        f"{path_open} (www.example.com)": "plain HTTP allowed for: /press*",
    }


def test_flags_distributions_without_standard_logging(aws):
    cf = aws.client("cloudfront", region_name="us-east-1")
    app = [_origin("app", "app.example.com", "https-only")]
    quiet = _distribution(cf, "quiet", app, aliases=["www.example.com"])
    logged = _distribution(cf, "logged", app)
    config = cf.get_distribution_config(Id=logged)
    config["DistributionConfig"]["Logging"] = {
        "Enabled": True,
        "IncludeCookies": False,
        "Bucket": "logs.s3.amazonaws.com",
        "Prefix": "cf/",
    }
    cf.update_distribution(
        Id=logged, DistributionConfig=config["DistributionConfig"], IfMatch=config["ETag"]
    )

    issues = {i.resource: i.message for i in logging_disabled(aws, "eu-west-1")}
    assert issues == {f"{quiet} (www.example.com)": "standard access logging is off"}


def _edge_function(aws, name, timeout):
    role = aws.client("iam").create_role(
        RoleName=f"{name}-role",
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )["Role"]["Arn"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(
            "index.py",
            "def handler(event, context):" + chr(92) + "n    return event" + chr(92) + "n",
        )
    lam = aws.client("lambda", region_name="us-east-1")
    return lam.create_function(
        FunctionName=name,
        Runtime="python3.12",
        Role=role,
        Handler="index.handler",
        Code={"ZipFile": buf.getvalue()},
        Timeout=timeout,
    )["FunctionArn"]


class _ListedDistributions:
    """moto never returns Lambda@Edge associations, so feed the listing by hand."""

    def __init__(self, aws, distributions):
        self._aws = aws
        self._pages = [{"DistributionList": {"Items": distributions}}]

    def client(self, name, region_name=None):
        if name != "cloudfront":
            return self._aws.client(name, region_name=region_name)
        pages = self._pages

        class _Paginator:
            def paginate(self):
                return pages

        class _Client:
            def get_paginator(self, _operation):
                return _Paginator()

        return _Client()


def _listed(dist_id, default_assoc, paths=(), aliases=()):
    def behavior(assoc):
        return {
            "LambdaFunctionAssociations": {
                "Items": [{"EventType": e, "LambdaFunctionARN": arn} for e, arn in assoc]
            }
        }

    return {
        "Id": dist_id,
        "Aliases": {"Items": list(aliases)},
        "DefaultCacheBehavior": behavior(default_assoc),
        "CacheBehaviors": {"Items": [{"PathPattern": p, **behavior(a)} for p, a in paths]},
    }


def test_flags_short_origin_edge_timeouts_only(aws):
    short = _edge_function(aws, "slow-origin", 3)
    roomy = _edge_function(aws, "roomy", 25)
    viewer = _edge_function(aws, "viewer-fn", 3)
    listing = _ListedDistributions(
        aws,
        [
            _listed(
                "EDGE1",
                [("origin-request", short), ("viewer-request", viewer)],
                paths=[("/api/*", [("origin-request", short)])],
                aliases=["www.example.com"],
            ),
            _listed("OK1", [("origin-response", roomy)]),
            _listed("NONE1", []),
        ],
    )

    issues = {i.resource: i.message for i in lambda_edge_short_timeout(listing, "eu-west-1")}
    assert issues == {
        "EDGE1 (www.example.com)": (
            "origin-request function slow-origin has a 3s timeout (limit 30s) "
            "on default (*), /api/*"
        )
    }
