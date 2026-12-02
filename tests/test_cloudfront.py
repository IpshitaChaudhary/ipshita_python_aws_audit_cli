from aws_audit.checks.cloudfront import origin_not_https


def _origin(origin_id, domain, policy=None):
    o = {"Id": origin_id, "DomainName": domain}
    if policy:
        o["CustomOriginConfig"] = {"HTTPPort": 80, "HTTPSPort": 443, "OriginProtocolPolicy": policy}
    else:
        o["S3OriginConfig"] = {"OriginAccessIdentity": ""}
    return o


def _distribution(cf, ref, origins, aliases=None):
    cfg = {
        "CallerReference": ref,
        "Comment": ref,
        "Enabled": True,
        "Origins": {"Quantity": len(origins), "Items": origins},
        "DefaultCacheBehavior": {
            "TargetOriginId": origins[0]["Id"],
            "ViewerProtocolPolicy": "redirect-to-https",
            "MinTTL": 0,
            "ForwardedValues": {"QueryString": False, "Cookies": {"Forward": "none"}},
        },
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
