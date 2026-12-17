import io
import json
import zipfile

from conftest import REGION

from aws_audit.checks.lambda_ import (
    deprecated_runtime,
    public_url,
    sqs_trigger_no_max_concurrency,
)


def _role(aws):
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = aws.client("iam").create_role(
        RoleName="fn-role", AssumeRolePolicyDocument=json.dumps(trust)
    )
    return role["Role"]["Arn"]


def _zip():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.py", "def handler(event, context):\n    return 'ok'\n")
    return buf.getvalue()


def _fn(aws, role, name, runtime):
    aws.client("lambda", region_name=REGION).create_function(
        FunctionName=name,
        Runtime=runtime,
        Role=role,
        Handler="index.handler",
        Code={"ZipFile": _zip()},
    )


def test_deprecated_runtime(aws):
    role = _role(aws)
    _fn(aws, role, "old-report", "python3.8")
    _fn(aws, role, "new-report", "python3.12")

    issues = list(deprecated_runtime(aws, REGION))

    assert [i.resource for i in issues] == ["old-report"]
    assert "python3.8" in issues[0].message


def test_public_url_flags_auth_none_only(aws):
    role = _role(aws)
    _fn(aws, role, "webhook", "python3.12")
    _fn(aws, role, "internal", "python3.12")
    client = aws.client("lambda", region_name=REGION)
    client.create_function_url_config(FunctionName="webhook", AuthType="NONE")
    client.create_function_url_config(FunctionName="internal", AuthType="AWS_IAM")

    issues = list(public_url(aws, REGION))

    assert [i.resource for i in issues] == ["webhook"]
    assert "AuthType NONE" in issues[0].message


class _NotFound(Exception):
    pass


class _StubLambda:
    """moto ignores Qualifier on function URL calls, so aliases need a stub.

    urls maps (function, qualifier or None) -> AuthType.
    """

    class exceptions:  # noqa: N801 - mirrors boto3's client.exceptions
        ResourceNotFoundException = _NotFound

    def __init__(self, aliases, urls):
        self.aliases, self.urls = aliases, urls

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        return self

    def paginate(self, FunctionName=None):  # noqa: N803 - boto3 parameter name
        if FunctionName is None:
            yield {"Functions": [{"FunctionName": f} for f in self.aliases]}
        else:
            yield {"Aliases": [{"Name": a} for a in self.aliases[FunctionName]]}

    def get_function_url_config(self, FunctionName, Qualifier=None):  # noqa: N803
        key = (FunctionName, Qualifier)
        if key not in self.urls:
            raise _NotFound()
        url = f"https://{FunctionName}-{Qualifier or 'latest'}.lambda-url.example/"
        return {"AuthType": self.urls[key], "FunctionUrl": url}


def test_public_url_on_alias():
    session = _StubLambda(
        aliases={"checkout": ["live", "canary"], "reports": []},
        urls={
            ("checkout", None): "AWS_IAM",
            ("checkout", "live"): "NONE",
            ("checkout", "canary"): "AWS_IAM",
            ("reports", None): "NONE",
        },
    )

    issues = list(public_url(session, REGION))

    assert sorted(i.resource for i in issues) == ["checkout:live", "reports"]


def test_no_functions(aws):
    assert list(deprecated_runtime(aws, REGION)) == []
    assert list(public_url(aws, REGION)) == []


def _queue_arn(aws, name):
    sqs = aws.client("sqs", region_name=REGION)
    url = sqs.create_queue(QueueName=name)["QueueUrl"]
    return sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]


def test_sqs_trigger_without_max_concurrency_is_flagged(aws):
    role = _role(aws)
    _fn(aws, role, "order-sync", "python3.12")
    _fn(aws, role, "email-sender", "python3.12")
    _fn(aws, role, "paused-worker", "python3.12")
    client = aws.client("lambda", region_name=REGION)
    client.create_event_source_mapping(
        FunctionName="order-sync", EventSourceArn=_queue_arn(aws, "orders"), BatchSize=10
    )
    client.create_event_source_mapping(
        FunctionName="email-sender",
        EventSourceArn=_queue_arn(aws, "emails"),
        ScalingConfig={"MaximumConcurrency": 5},
    )
    client.create_event_source_mapping(
        FunctionName="paused-worker", EventSourceArn=_queue_arn(aws, "paused"), Enabled=False
    )

    issues = list(sqs_trigger_no_max_concurrency(aws, REGION))

    assert [i.resource for i in issues] == ["order-sync"]
    assert "queue orders" in issues[0].message


class _Mappings:
    def __init__(self, mappings):
        self.mappings = mappings

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        return self

    def paginate(self):
        return [{"EventSourceMappings": self.mappings}]


def _mapping(uuid, source, state="Enabled", scaling=None):
    m = {
        "UUID": uuid,
        "EventSourceArn": source,
        "FunctionArn": f"arn:aws:lambda:{REGION}:123456789012:function:{uuid}-fn",
        "State": state,
    }
    if scaling is not None:
        m["ScalingConfig"] = scaling
    return m


def test_only_enabled_sqs_triggers_count():
    sqs = f"arn:aws:sqs:{REGION}:123456789012:jobs"
    stub = _Mappings(
        [
            _mapping("a", sqs),
            _mapping("b", sqs, scaling={}),
            _mapping("c", sqs, scaling={"MaximumConcurrency": 2}),
            _mapping("d", sqs, state="Disabled"),
            _mapping("e", f"arn:aws:kinesis:{REGION}:123456789012:stream/clicks"),
            _mapping("f", f"arn:aws:dynamodb:{REGION}:123456789012:table/t/stream/2026"),
        ]
    )
    issues = list(sqs_trigger_no_max_concurrency(stub, REGION))
    assert [i.resource for i in issues] == ["a-fn", "b-fn"]


def test_no_triggers(aws):
    assert list(sqs_trigger_no_max_concurrency(aws, REGION)) == []
