from conftest import REGION

from aws_audit.checks.autoscaling import launch_template_imdsv1, scaling_suspended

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


def test_no_groups_no_issues(aws):
    assert list(launch_template_imdsv1(aws, REGION)) == []
