import pytest
from botocore.exceptions import ClientError
from conftest import REGION

from aws_audit.checks.autoscaling import (
    at_max_capacity,
    launch_template_imdsv1,
    scaling_suspended,
    warm_pool_running,
)

AMI = "ami-12c6146b"


def _group(aws, name):
    ec2 = aws.client("ec2", region_name=REGION)
    asg = aws.client("autoscaling", region_name=REGION)
    lt = ec2.create_launch_template(
        LaunchTemplateName=f"lt-{name}",
        LaunchTemplateData={"ImageId": AMI, "InstanceType": "t3.micro"},
    )["LaunchTemplate"]["LaunchTemplateId"]
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": lt},
        MinSize=0,
        MaxSize=2,
        AvailabilityZones=[f"{REGION}a"],
    )
    return asg


def test_clean_account_has_no_issues(aws):
    _group(aws, "web")
    assert list(scaling_suspended(aws, REGION)) == []


def test_asg_with_scale_in_paused(aws):
    asg = _group(aws, "web")
    _group(aws, "batch")
    asg.suspend_processes(AutoScalingGroupName="web", ScalingProcesses=["Terminate", "AZRebalance"])
    issues = list(scaling_suspended(aws, REGION))
    assert [i.resource for i in issues] == ["asg/web"]
    # AZRebalance alone does not stop scaling, so it is not listed
    assert "suspended processes: Terminate;" in issues[0].message
    assert "never removed" in issues[0].message


def test_asg_with_only_rebalance_paused_is_fine(aws):
    asg = _group(aws, "web")
    asg.suspend_processes(AutoScalingGroupName="web", ScalingProcesses=["AZRebalance"])
    assert list(scaling_suspended(aws, REGION)) == []


def test_ecs_service_with_scale_in_paused(aws):
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="prod")
    ecs.register_task_definition(
        family="app", containerDefinitions=[{"name": "app", "image": "nginx", "memory": 128}]
    )
    aas = aws.client("application-autoscaling", region_name=REGION)
    for svc, paused in (("api", True), ("web", False)):
        ecs.create_service(cluster="prod", serviceName=svc, taskDefinition="app", desiredCount=1)
        aas.register_scalable_target(
            ServiceNamespace="ecs",
            ResourceId=f"service/prod/{svc}",
            ScalableDimension="ecs:service:DesiredCount",
            MinCapacity=2,
            MaxCapacity=10,
            SuspendedState={"DynamicScalingInSuspended": paused},
        )
    issues = list(scaling_suspended(aws, REGION))
    assert [i.resource for i in issues] == ["ecs/service/prod/api"]
    assert issues[0].message.startswith("scale-in suspended (ecs:service:DesiredCount)")


def _ecs_target(aws, suspended):
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="prod")
    ecs.register_task_definition(
        family="app", containerDefinitions=[{"name": "app", "image": "nginx", "memory": 128}]
    )
    ecs.create_service(cluster="prod", serviceName="api", taskDefinition="app", desiredCount=1)
    aws.client("application-autoscaling", region_name=REGION).register_scalable_target(
        ServiceNamespace="ecs",
        ResourceId="service/prod/api",
        ScalableDimension="ecs:service:DesiredCount",
        MinCapacity=2,
        MaxCapacity=10,
        SuspendedState=suspended,
    )


def test_ecs_service_with_scale_out_paused_cannot_grow(aws):
    _ecs_target(aws, {"DynamicScalingOutSuspended": True})
    issues = list(scaling_suspended(aws, REGION))
    assert [i.resource for i in issues] == ["ecs/service/prod/api"]
    assert issues[0].message.startswith("scale-out suspended")
    assert "cannot grow under load" in issues[0].message
    assert "never removed" not in issues[0].message  # scale-in is not paused


def test_other_application_autoscaling_errors_are_raised(aws):
    class Denied:
        def get_paginator(self, name):
            return self

        def paginate(self, **_):
            error = {"Error": {"Code": "AccessDeniedException", "Message": "no"}}
            raise ClientError(error, "DescribeScalableTargets")

    class Session:
        def client(self, service, region_name=None):
            if service == "application-autoscaling":
                return Denied()
            return aws.client(service, region_name=region_name)

    with pytest.raises(ClientError, match="AccessDeniedException"):
        list(scaling_suspended(Session(), REGION))


def _lt_group(aws, name, metadata=None):
    ec2 = aws.client("ec2", region_name=REGION)
    asg = aws.client("autoscaling", region_name=REGION)
    data = {"ImageId": AMI, "InstanceType": "t3.micro"}
    if metadata:
        data["MetadataOptions"] = metadata
    lt = ec2.create_launch_template(LaunchTemplateName=f"lt-{name}", LaunchTemplateData=data)
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={
            "LaunchTemplateId": lt["LaunchTemplate"]["LaunchTemplateId"],
            "Version": "$Latest",
        },
        MinSize=0,
        MaxSize=1,
        AvailabilityZones=[f"{REGION}a"],
    )


def test_launch_template_allowing_imdsv1_is_flagged(aws):
    _lt_group(aws, "web")
    _lt_group(aws, "api", {"HttpTokens": "optional"})
    _lt_group(aws, "safe", {"HttpTokens": "required"})
    _lt_group(aws, "off", {"HttpEndpoint": "disabled"})
    issues = list(launch_template_imdsv1(aws, REGION))
    assert sorted(i.resource for i in issues) == ["asg/api", "asg/web"]
    assert "allows IMDSv1" in issues[0].message


def _template(aws, name):
    ec2 = aws.client("ec2", region_name=REGION)
    return ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": AMI, "InstanceType": "t3.micro"},
    )["LaunchTemplate"]["LaunchTemplateId"]


def test_mixed_instances_group_is_checked_through_its_template(aws):
    asg = aws.client("autoscaling", region_name=REGION)
    asg.create_auto_scaling_group(
        AutoScalingGroupName="mixed",
        MixedInstancesPolicy={
            "LaunchTemplate": {
                "LaunchTemplateSpecification": {
                    "LaunchTemplateId": _template(aws, "lt-mixed"),
                    "Version": "$Latest",
                }
            }
        },
        MinSize=0,
        MaxSize=1,
        AvailabilityZones=[f"{REGION}a"],
    )
    assert [i.resource for i in launch_template_imdsv1(aws, REGION)] == ["asg/mixed"]


def test_group_on_a_launch_configuration_is_skipped(aws):
    asg = aws.client("autoscaling", region_name=REGION)
    asg.create_launch_configuration(
        LaunchConfigurationName="old", ImageId=AMI, InstanceType="t3.micro"
    )
    asg.create_auto_scaling_group(
        AutoScalingGroupName="legacy",
        LaunchConfigurationName="old",
        MinSize=0,
        MaxSize=1,
        AvailabilityZones=[f"{REGION}a"],
    )
    assert list(launch_template_imdsv1(aws, REGION)) == []


def test_group_whose_template_was_deleted_is_skipped(aws):
    _lt_group(aws, "orphan")
    ec2 = aws.client("ec2", region_name=REGION)
    ec2.delete_launch_template(LaunchTemplateName="lt-orphan")
    assert list(launch_template_imdsv1(aws, REGION)) == []


def test_unexpected_template_errors_are_not_swallowed(aws):
    class DenyingEc2:
        def describe_launch_template_versions(self, **_):
            error = {"Error": {"Code": "UnauthorizedOperation", "Message": "no"}}
            raise ClientError(error, "DescribeLaunchTemplateVersions")

    class Session:
        def client(self, service, region_name=None):
            if service == "ec2":
                return DenyingEc2()
            return aws.client(service, region_name=region_name)

    _lt_group(aws, "web")
    with pytest.raises(ClientError, match="UnauthorizedOperation"):
        list(launch_template_imdsv1(Session(), REGION))


def test_no_groups_no_issues(aws):
    assert list(launch_template_imdsv1(aws, REGION)) == []


def test_running_warm_pool_is_flagged_and_other_pools_are_not(aws):
    asg = _group(aws, "sale")
    _group(aws, "cheap")
    _group(aws, "default-mode")
    _group(aws, "no-pool")
    asg.put_warm_pool(AutoScalingGroupName="sale", PoolState="Running", MinSize=2)
    asg.put_warm_pool(AutoScalingGroupName="cheap", PoolState="Stopped", MinSize=2)
    asg.put_warm_pool(AutoScalingGroupName="default-mode", MinSize=2)  # AWS default: Stopped

    issues = list(warm_pool_running(aws, REGION))

    assert [i.resource for i in issues] == ["asg/sale"]
    assert "warm pool is Running" in issues[0].message
    assert "delete the pool or switch it to Stopped" in issues[0].message


class _GroupsStub:
    """Serve describe_auto_scaling_groups directly: moto does not report pool size or status."""

    def __init__(self, groups):
        self.groups = groups
        self.pages = 0

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        assert operation == "describe_auto_scaling_groups"
        return self

    def paginate(self):
        self.pages += 1
        return [{"AutoScalingGroups": self.groups[:2]}, {"AutoScalingGroups": self.groups[2:]}]


def _pool_group(name, state="Running", status=None, size=None):
    pool = {"MinSize": 2, "PoolState": state}
    if status:
        pool["Status"] = status
    group = {"AutoScalingGroupName": name, "WarmPoolConfiguration": pool}
    if size is not None:
        group["WarmPoolSize"] = size
    return group


def test_warm_pool_size_status_and_paging():
    stub = _GroupsStub(
        [
            _pool_group("a", size=2),
            _pool_group("deleting", status="PendingDelete", size=2),
            _pool_group("b"),  # size not reported
            {"AutoScalingGroupName": "plain"},  # no WarmPoolConfiguration key at all
            _pool_group("hibernated", state="Hibernated", size=3),
        ]
    )

    issues = {i.resource: i.message for i in warm_pool_running(stub, REGION)}

    assert sorted(issues) == ["asg/a", "asg/b"]  # groups on the second page are reached
    assert "holds 2 instance(s)" in issues["asg/a"]
    assert "holds its instances" in issues["asg/b"]
    assert stub.pages == 1


def test_no_groups_for_warm_pool_check(aws):
    assert list(warm_pool_running(aws, REGION)) == []


def test_asg_pinned_at_its_maximum_is_flagged(aws):
    asg = _group(aws, "full")
    for name in ("half", "fixed", "empty"):
        _group(aws, name)
    asg.update_auto_scaling_group(AutoScalingGroupName="full", DesiredCapacity=2)
    asg.update_auto_scaling_group(AutoScalingGroupName="half", DesiredCapacity=1)
    asg.update_auto_scaling_group(
        AutoScalingGroupName="fixed", MinSize=2, MaxSize=2, DesiredCapacity=2
    )

    issues = list(at_max_capacity(aws, REGION))

    assert [i.resource for i in issues] == ["asg/full"]
    assert "desired capacity 2 is the maximum (2)" in issues[0].message
    assert "no instance is added" in issues[0].message


def test_ecs_service_pinned_at_its_maximum_is_flagged(aws):
    ecs = aws.client("ecs", region_name=REGION)
    aas = aws.client("application-autoscaling", region_name=REGION)
    ecs.create_cluster(clusterName="prod")
    ecs.register_task_definition(
        family="app", containerDefinitions=[{"name": "app", "image": "nginx", "memory": 128}]
    )
    # name: (running tasks, minimum, maximum, has a scalable target)
    services = {
        "api": (3, 1, 3, True),  # at its maximum
        "web": (2, 1, 3, True),  # room to grow
        "fixed": (2, 2, 2, True),  # fixed size on purpose
        "manual": (5, 0, 0, False),  # no scalable target: nothing to compare with
    }
    for name, (running, low, high, scaled) in services.items():
        ecs.create_service(
            cluster="prod", serviceName=name, taskDefinition="app", desiredCount=running
        )
        if scaled:
            aas.register_scalable_target(
                ServiceNamespace="ecs",
                ResourceId=f"service/prod/{name}",
                ScalableDimension="ecs:service:DesiredCount",
                MinCapacity=low,
                MaxCapacity=high,
            )

    issues = list(at_max_capacity(aws, REGION))

    assert [i.resource for i in issues] == ["ecs/service/prod/api"]
    assert "desired count 3 is the maximum (3)" in issues[0].message
    assert "no task is added" in issues[0].message


def test_nothing_to_scale_for_max_capacity_check(aws):
    assert list(at_max_capacity(aws, REGION)) == []
