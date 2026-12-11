from aws_audit.checks.cloudfront import logging_disabled, origin_not_https, viewer_http_allowed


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
