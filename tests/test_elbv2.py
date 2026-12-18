from conftest import REGION

from aws_audit.checks.elbv2 import http_not_redirected, load_balancers_without_targets


def _alb(aws, name):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.0.{i}.0/24", AvailabilityZone=f"{REGION}{az}")[
            "Subnet"
        ]["SubnetId"]
        for i, az in enumerate("ab")
    ]
    elb = aws.client("elbv2", region_name=REGION)
    lb = elb.create_load_balancer(Name=name, Subnets=subnets)["LoadBalancers"][0]
    tg = elb.create_target_group(Name=f"{name}-tg", Protocol="HTTP", Port=80, VpcId=vpc)
    return elb, lb["LoadBalancerArn"], tg["TargetGroups"][0]["TargetGroupArn"]


def test_http_forward_is_flagged_redirect_is_not(aws):
    elb, lb, tg = _alb(aws, "shop")
    elb.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTP",
        Port=8080,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )
    elb.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[
            {
                "Type": "redirect",
                "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"},
            }
        ],
    )

    issues = list(http_not_redirected(aws, REGION))

    assert [i.resource for i in issues] == ["shop:8080"]


def test_no_load_balancers(aws):
    assert list(http_not_redirected(aws, REGION)) == []


def _forward(elb, lb, tg):
    elb.create_listener(
        LoadBalancerArn=lb,
        Protocol="HTTP",
        Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}],
    )


def test_load_balancer_with_empty_target_group_is_flagged(aws):
    elb, lb, tg = _alb(aws, "old-api")
    _forward(elb, lb, tg)

    issues = list(load_balancers_without_targets(aws, REGION))

    assert [i.resource for i in issues] == ["old-api"]
    assert "no registered targets" in issues[0].message


def test_load_balancer_with_a_registered_target_is_not_flagged(aws):
    elb, lb, tg = _alb(aws, "live-api")
    _forward(elb, lb, tg)
    ec2 = aws.client("ec2", region_name=REGION)
    instance = ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)["Instances"][0]
    elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": instance["InstanceId"]}])

    assert list(load_balancers_without_targets(aws, REGION)) == []


def test_redirect_only_load_balancer_is_not_flagged(aws):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.1.{i}.0/24", AvailabilityZone=f"{REGION}{az}")[
            "Subnet"
        ]["SubnetId"]
        for i, az in enumerate("ab")
    ]
    elb = aws.client("elbv2", region_name=REGION)
    lb = elb.create_load_balancer(Name="redirector", Subnets=subnets)["LoadBalancers"][0]
    elb.create_listener(
        LoadBalancerArn=lb["LoadBalancerArn"],
        Protocol="HTTP",
        Port=80,
        DefaultActions=[
            {
                "Type": "redirect",
                "RedirectConfig": {"Protocol": "HTTPS", "Port": "443", "StatusCode": "HTTP_301"},
            }
        ],
    )

    assert list(load_balancers_without_targets(aws, REGION)) == []


def test_load_balancer_with_nothing_attached_is_flagged(aws):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.2.0.0/16")["Vpc"]["VpcId"]
    subnets = [
        ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.2.{i}.0/24", AvailabilityZone=f"{REGION}{az}")[
            "Subnet"
        ]["SubnetId"]
        for i, az in enumerate("ab")
    ]
    aws.client("elbv2", region_name=REGION).create_load_balancer(Name="bare", Subnets=subnets)

    issues = list(load_balancers_without_targets(aws, REGION))

    assert [i.resource for i in issues] == ["bare"]
    assert "no listeners" in issues[0].message
