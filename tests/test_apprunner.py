from conftest import REGION

from aws_audit.checks.apprunner import single_instance

ARN = f"arn:aws:apprunner:{REGION}:123456789012"


class _AppRunnerStub:
    """moto cannot create App Runner scaling configurations, so serve the calls directly."""

    def __init__(self, services, configs):
        self.services = services  # name -> (status, configuration name or None)
        self.configs = configs  # configuration name -> (min size, max size)
        self.config_calls = []

    def client(self, service, region_name):
        assert service == "apprunner"
        return self

    def get_paginator(self, operation):
        assert operation == "list_services"
        return self

    def paginate(self):
        items = [
            {"ServiceName": n, "ServiceArn": f"{ARN}:service/{n}/id", "Status": status}
            for n, (status, _) in self.services.items()
        ]
        return [{"ServiceSummaryList": items[:2]}, {"ServiceSummaryList": items[2:]}]

    def describe_service(self, ServiceArn):
        name = ServiceArn.split("/")[1]
        config = self.services[name][1]
        service = {"ServiceName": name}
        if config:
            service["AutoScalingConfigurationSummary"] = {
                "AutoScalingConfigurationArn": f"{ARN}:autoscalingconfiguration/{config}/1/id"
            }
        return {"Service": service}

    def describe_auto_scaling_configuration(self, AutoScalingConfigurationArn):
        self.config_calls.append(AutoScalingConfigurationArn)
        low, high = self.configs[AutoScalingConfigurationArn.split("/")[1]]
        return {"AutoScalingConfiguration": {"MinSize": low, "MaxSize": high}}


def test_single_instance_services_are_flagged():
    stub = _AppRunnerStub(
        {
            "web": ("RUNNING", "default"),  # the default configuration: minimum 1
            "api": ("RUNNING", "ha"),  # minimum 2: fine
            "worker": ("RUNNING", "fixed"),  # min 1, max 1
            "paused": ("PAUSED", "default"),
            "new": ("OPERATION_IN_PROGRESS", "default"),
            "bare": ("RUNNING", None),  # no configuration reported: nothing to judge
        },
        {"default": (1, 25), "ha": (2, 10), "fixed": (1, 1)},
    )

    issues = {i.resource: i.message for i in single_instance(stub, REGION)}

    assert sorted(issues) == ["apprunner/web", "apprunner/worker"]
    assert "minimum of 1 instance(s);" in issues["apprunner/web"]
    assert "never grow past one instance" not in issues["apprunner/web"]
    assert "never grow past one instance" in issues["apprunner/worker"]
    assert "set the minimum to 2 or more" in issues["apprunner/web"]


def test_scaling_configuration_is_read_once_when_shared():
    stub = _AppRunnerStub(
        {
            "a": ("RUNNING", "default"),
            "b": ("RUNNING", "default"),
            "c": ("RUNNING", "default"),
        },
        {"default": (1, 25)},
    )

    issues = list(single_instance(stub, REGION))

    assert [i.resource for i in issues] == ["apprunner/a", "apprunner/b", "apprunner/c"]
    assert len(stub.config_calls) == 1  # three services, one configuration


def test_no_app_runner_services():
    assert list(single_instance(_AppRunnerStub({}, {}), REGION)) == []
