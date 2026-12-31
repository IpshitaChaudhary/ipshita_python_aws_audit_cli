from conftest import REGION

from aws_audit.checks.ec2 import (
    ebs_default_encryption,
    imdsv2_not_required,
    public_snapshots,
    unencrypted_volumes,
)
from aws_audit.cli import main

AMI = "ami-12c6146b"  # one of moto's built-in images


def _instance(ec2, name):
    inst = ec2.run_instances(
        ImageId=AMI,
        MinCount=1,
        MaxCount=1,
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}],
    )["Instances"][0]
    return inst["InstanceId"]


class _StubSession:
    """moto does not model MetadataOptions, so feed describe_instances pages directly."""

    def __init__(self, instances):
        self.instances = instances
        self.filters = None

    def client(self, service, region_name):
        return self

    def get_paginator(self, operation):
        return self

    def paginate(self, Filters):  # noqa: N803 - boto3 parameter name
        self.filters = Filters
        return [{"Reservations": [{"Instances": self.instances}]}]


def _meta(instance_id, name, tokens, endpoint="enabled"):
    return {
        "InstanceId": instance_id,
        "Tags": [{"Key": "Name", "Value": name}],
        "MetadataOptions": {"HttpTokens": tokens, "HttpEndpoint": endpoint},
    }


def test_ebs_default_encryption(aws):
    ec2 = aws.client("ec2", region_name=REGION)
    assert [i.resource for i in ebs_default_encryption(aws, REGION)] == [f"ebs-defaults/{REGION}"]
    ec2.enable_ebs_encryption_by_default()
    assert list(ebs_default_encryption(aws, REGION)) == []


def test_unencrypted_volumes(aws):
    ec2 = aws.client("ec2", region_name=REGION)
    plain = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8, VolumeType="gp3")
    ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8, VolumeType="gp3", Encrypted=True)

    issues = list(unencrypted_volumes(aws, REGION))

    assert [i.resource for i in issues] == [plain["VolumeId"]]
    assert "8 GiB gp3" in issues[0].message and "not attached" in issues[0].message


def test_imdsv2():
    session = _StubSession(
        [
            _meta("i-legacy", "legacy", "optional"),
            _meta("i-hardened", "hardened", "required"),
            _meta("i-noimds", "no-imds", "optional", endpoint="disabled"),
        ]
    )

    issues = list(imdsv2_not_required(session, REGION))

    assert [i.resource for i in issues] == ["i-legacy (legacy)"]
    states = session.filters[0]["Values"]
    assert "terminated" not in states and "running" in states and "stopped" in states


def test_scan_ec2_end_to_end(aws, capsys):
    ec2 = aws.client("ec2", region_name=REGION)
    _instance(ec2, "legacy")  # launched without MetadataOptions -> IMDSv1 allowed

    code = main(["scan", "--region", REGION, "--check", "ec2", "--format", "json"])

    out = capsys.readouterr().out
    assert code == 1  # high-severity IMDS finding fails the default --fail-on high
    assert '"ec2.imdsv2-not-required"' in out
    assert main(["scan", "--region", REGION, "--check", "ec2", "--fail-on", "critical"]) == 0


def test_unattached_eip(aws):
    from aws_audit.checks.ec2 import unattached_eips

    ec2 = aws.client("ec2", region_name=REGION)
    idle = ec2.allocate_address(Domain="vpc")
    used = ec2.allocate_address(Domain="vpc")
    iid = _instance(ec2, "web")
    ec2.associate_address(AllocationId=used["AllocationId"], InstanceId=iid)

    issues = list(unattached_eips(aws, REGION))

    assert [i.resource for i in issues] == [idle["AllocationId"]]
    assert idle["PublicIp"] in issues[0].message


def test_unattached_volume(aws):
    from aws_audit.checks.ec2 import unattached_volumes

    ec2 = aws.client("ec2", region_name=REGION)
    loose = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=20, VolumeType="gp3")
    iid = _instance(ec2, "db")
    used = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=10, VolumeType="gp3")
    ec2.attach_volume(VolumeId=used["VolumeId"], InstanceId=iid, Device="/dev/sdf")

    issues = list(unattached_volumes(aws, REGION))

    assert [i.resource for i in issues] == [loose["VolumeId"]]
    assert "20 GiB gp3" in issues[0].message


def test_sg_admin_ports(aws):
    from aws_audit.checks.ec2 import sg_admin_ports
    from aws_audit.models import Severity

    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]

    def sg(name, perms):
        gid = ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=perms)
        return gid

    ssh = sg(
        "ssh-world",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    sg(
        "https-world",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            }
        ],
    )
    sg(
        "db-office",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 5432,
                "ToPort": 5432,
                "IpRanges": [{"CidrIp": "203.0.113.10/32"}],
            }
        ],
    )
    wide = sg(
        "range-v6",
        [
            {
                "IpProtocol": "tcp",
                "FromPort": 3000,
                "ToPort": 7000,
                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
            }
        ],
    )
    allt = sg("all-traffic", [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    issues = {i.resource.split(" ")[0]: i for i in sg_admin_ports(aws, REGION)}

    assert set(issues) == {ssh, wide, allt}
    assert "22 (SSH)" in issues[ssh].message
    assert "3306 (MySQL)" in issues[wide].message and "6379 (Redis)" in issues[wide].message
    assert "22 (SSH)" not in issues[wide].message
    assert issues[allt].severity is Severity.CRITICAL


def test_min_severity_hides_output_but_not_failures(aws, capsys):
    aws.client("ec2", region_name=REGION).create_volume(AvailabilityZone=f"{REGION}a", Size=8)
    # one unattached (low) and unencrypted (high) volume, plus EBS default encryption off (medium)

    code = main(["scan", "--region", REGION, "--check", "ec2", "--min-severity", "high"])

    captured = capsys.readouterr()
    assert code == 1
    assert "ec2.ebs-unencrypted-volume" in captured.out
    assert "ec2.unattached-volume" not in captured.out
    assert "2 finding(s) below high not shown" in captured.err

    # hiding output never hides a failure
    args = ["scan", "--region", REGION, "--check", "ec2.unattached-volume"]
    assert main([*args, "--min-severity", "critical", "--fail-on", "low"]) == 1


def test_public_snapshots(aws):
    ec2 = aws.client("ec2", region_name=REGION)
    vol = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8)["VolumeId"]
    public = ec2.create_snapshot(
        VolumeId=vol,
        TagSpecifications=[{"ResourceType": "snapshot", "Tags": [{"Key": "Name", "Value": "db"}]}],
    )["SnapshotId"]
    shared = ec2.create_snapshot(VolumeId=vol)["SnapshotId"]
    ec2.create_snapshot(VolumeId=vol)  # private
    ec2.modify_snapshot_attribute(
        SnapshotId=public,
        Attribute="createVolumePermission",
        OperationType="add",
        GroupNames=["all"],
    )
    ec2.modify_snapshot_attribute(  # shared with one account: not public
        SnapshotId=shared,
        Attribute="createVolumePermission",
        OperationType="add",
        UserIds=["111122223333"],
    )

    issues = list(public_snapshots(aws, REGION))

    assert [i.resource for i in issues] == [f"{public} (db)"]
    assert "any AWS account" in issues[0].message


def test_shared_key_pairs(aws):
    from aws_audit.checks.ec2 import shared_key_pairs

    ec2 = aws.client("ec2", region_name=REGION)
    for key in ("team-key", "solo-key"):
        ec2.create_key_pair(KeyName=key)
    for n in range(6):
        ec2.run_instances(
            ImageId=AMI,
            MinCount=1,
            MaxCount=1,
            KeyName="team-key",
            TagSpecifications=[
                {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": f"web-{n}"}]}
            ],
        )
    ec2.run_instances(ImageId=AMI, MinCount=1, MaxCount=1, KeyName="solo-key")
    _instance(ec2, "no-key")  # launched without a key pair: never counted

    issues = list(shared_key_pairs(aws, REGION))
    assert [i.resource for i in issues] == ["key-pair/team-key"]
    assert issues[0].message.startswith(
        "launched on 6 instances (web-0, web-1, web-2, web-3, web-4 and 1 more)"
    )


def test_shared_key_pair_ignores_terminated(aws):
    from aws_audit.checks.ec2 import shared_key_pairs

    ec2 = aws.client("ec2", region_name=REGION)
    ec2.create_key_pair(KeyName="old-key")
    ids = [
        i["InstanceId"]
        for i in ec2.run_instances(ImageId=AMI, MinCount=3, MaxCount=3, KeyName="old-key")[
            "Instances"
        ]
    ]
    assert len(list(shared_key_pairs(aws, REGION))) == 1
    ec2.terminate_instances(InstanceIds=ids[:1])
    assert list(shared_key_pairs(aws, REGION)) == []


def _stopped_instance(aws, tags=None):
    ec2 = aws.client("ec2", region_name=REGION)
    kwargs = {"TagSpecifications": [{"ResourceType": "instance", "Tags": tags}]} if tags else {}
    iid = ec2.run_instances(ImageId="ami-12c6146b", MinCount=1, MaxCount=1, **kwargs)["Instances"][
        0
    ]["InstanceId"]
    ec2.stop_instances(InstanceIds=[iid])
    return iid


def test_instance_stopped_for_weeks_is_flagged(aws, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from aws_audit.checks import ec2 as mod

    iid = _stopped_instance(aws, [{"Key": "Name", "Value": "old-bastion"}])
    assert list(mod.instance_stopped_long(aws, REGION)) == []  # just stopped
    later = datetime.now(timezone.utc) + timedelta(days=45)
    monkeypatch.setattr(mod, "_now", lambda: later)
    issues = list(mod.instance_stopped_long(aws, REGION))
    assert [i.resource for i in issues] == [f"{iid} (old-bastion)"]
    assert "stopped for 45 days" in issues[0].message


def test_stopped_instance_in_scaling_group_is_skipped(aws, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from aws_audit.checks import ec2 as mod

    _stopped_instance(aws, [{"Key": "aws:autoscaling:groupName", "Value": "warm"}])
    later = datetime.now(timezone.utc) + timedelta(days=45)
    monkeypatch.setattr(mod, "_now", lambda: later)
    assert list(mod.instance_stopped_long(aws, REGION)) == []


def _sg(ec2, vpc, name):
    return ec2.create_security_group(GroupName=name, Description=name, VpcId=vpc)["GroupId"]


def test_unused_security_group_is_flagged_and_used_ones_are_not(aws):
    from aws_audit.checks.ec2 import unused_security_groups

    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.0.0/24")["Subnet"]["SubnetId"]
    attached = _sg(ec2, vpc, "attached")
    referenced = _sg(ec2, vpc, "referenced")
    in_template = _sg(ec2, vpc, "in-template")
    leftover = _sg(ec2, vpc, "old-stack")
    ec2.run_instances(
        ImageId="ami-12345678",
        MinCount=1,
        MaxCount=1,
        SubnetId=subnet,
        SecurityGroupIds=[attached],
    )
    ec2.authorize_security_group_ingress(
        GroupId=attached,
        IpPermissions=[
            {
                "IpProtocol": "tcp",
                "FromPort": 6379,
                "ToPort": 6379,
                "UserIdGroupPairs": [{"GroupId": referenced}],
            }
        ],
    )
    ec2.create_launch_template(
        LaunchTemplateName="lt",
        LaunchTemplateData={"ImageId": "ami-12345678", "SecurityGroupIds": [in_template]},
    )

    issues = list(unused_security_groups(aws, REGION))

    assert [i.resource for i in issues] == [f"{leftover} (old-stack)"]
    assert vpc in issues[0].message


def test_default_security_group_is_never_flagged(aws):
    from aws_audit.checks.ec2 import unused_security_groups

    # A fresh account only has the default group of the default VPC.
    assert list(unused_security_groups(aws, REGION)) == []


def test_self_referencing_group_is_still_flagged(aws):
    from aws_audit.checks.ec2 import unused_security_groups

    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    cluster = _sg(ec2, vpc, "old-cluster")
    ec2.authorize_security_group_ingress(
        GroupId=cluster,
        IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": cluster}]}],
    )

    issues = list(unused_security_groups(aws, REGION))

    assert [i.resource for i in issues] == [f"{cluster} (old-cluster)"]


def test_groups_named_by_idle_scaling_config_and_ecs_service_are_used(aws):
    from aws_audit.checks.ec2 import unused_security_groups

    ec2 = aws.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.0.0/24")["Subnet"]["SubnetId"]
    old_version = _sg(ec2, vpc, "old-template-version")
    legacy = _sg(ec2, vpc, "launch-config")
    idle_service = _sg(ec2, vpc, "scaled-to-zero")
    ec2.create_launch_template(
        LaunchTemplateName="web-template",
        LaunchTemplateData={"ImageId": "ami-12345678", "SecurityGroupIds": [old_version]},
    )
    ec2.create_launch_template_version(
        LaunchTemplateName="web-template",
        LaunchTemplateData={"ImageId": "ami-12345678"},
    )
    aws.client("autoscaling", region_name=REGION).create_launch_configuration(
        LaunchConfigurationName="legacy",
        ImageId="ami-12345678",
        InstanceType="t3.micro",
        SecurityGroups=[legacy],
    )
    ecs = aws.client("ecs", region_name=REGION)
    ecs.create_cluster(clusterName="apps")
    ecs.register_task_definition(
        family="web",
        containerDefinitions=[{"name": "web", "image": "nginx", "memory": 128}],
    )
    ecs.create_service(
        cluster="apps",
        serviceName="web",
        taskDefinition="web",
        desiredCount=0,
        launchType="EC2",
        networkConfiguration={
            "awsvpcConfiguration": {"subnets": [subnet], "securityGroups": [idle_service]}
        },
    )

    assert list(unused_security_groups(aws, REGION)) == []


def _running(aws, image=AMI, name=None):
    extra = {}
    if name:
        extra["TagSpecifications"] = [
            {"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": name}]}
        ]
    ec2 = aws.client("ec2", region_name=REGION)
    inst = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, **extra)["Instances"][0]
    return inst["InstanceId"]


def _pretend_image_is_old(monkeypatch, mod):
    """moto stamps its images with today's date, so fix both clocks."""
    from datetime import datetime, timezone

    now = datetime(2026, 12, 24, tzinfo=timezone.utc)
    created = datetime(2021, 3, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(mod, "_now", lambda: now)
    monkeypatch.setattr(mod, "_ami_created", lambda value: created)
    return f"{(now - created).days:,} days old"


def test_fresh_image_is_not_flagged(aws):
    from aws_audit.checks import ec2 as mod

    _running(aws)
    assert list(mod.instance_old_ami(aws, REGION)) == []


def test_old_image_is_one_issue_listing_its_instances(aws, monkeypatch):
    from aws_audit.checks import ec2 as mod

    first = _running(aws, name="legacy-api")
    _running(aws)
    _running(aws)
    age = _pretend_image_is_old(monkeypatch, mod)
    issues = list(mod.instance_old_ami(aws, REGION))
    assert len(issues) == 1
    assert issues[0].resource.startswith(AMI)
    assert age in issues[0].message
    assert "3 running instances" in issues[0].message
    assert f"{first} (legacy-api)" in issues[0].message


def test_many_instances_on_one_old_image_are_summarised(aws, monkeypatch):
    from aws_audit.checks import ec2 as mod

    for _ in range(5):
        _running(aws)
    _pretend_image_is_old(monkeypatch, mod)
    (issue,) = mod.instance_old_ami(aws, REGION)
    assert "5 running instances" in issue.message
    assert "and 2 more" in issue.message


def test_missing_image_is_reported_and_does_not_break_the_check(aws):
    from aws_audit.checks import ec2 as mod

    ec2 = aws.client("ec2", region_name=REGION)
    source = _running(aws)  # healthy instance on a current image, same region
    image = ec2.create_image(InstanceId=source, Name="golden")["ImageId"]
    _running(aws, image=image)
    ec2.deregister_image(ImageId=image)
    issues = list(mod.instance_old_ami(aws, REGION))
    assert [i.resource for i in issues] == [image]
    assert "no longer exists or is not shared" in issues[0].message
    assert "1 running instance (" in issues[0].message


def test_stopped_instances_are_not_looked_at(aws, monkeypatch):
    from aws_audit.checks import ec2 as mod

    iid = _running(aws)
    aws.client("ec2", region_name=REGION).stop_instances(InstanceIds=[iid])
    _pretend_image_is_old(monkeypatch, mod)
    assert list(mod.instance_old_ami(aws, REGION)) == []


def test_image_creation_date_with_z_suffix_parses():
    from datetime import datetime, timezone

    from aws_audit.checks.ec2 import _ami_created

    assert _ami_created("2021-03-01T10:20:30.000Z") == datetime(
        2021, 3, 1, 10, 20, 30, tzinfo=timezone.utc
    )


def _nat_stack(ec2, name="shared-nat"):
    """A VPC with one subnet and a NAT gateway; returns (vpc id, subnet id, gateway id)."""
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]
    eip = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(
        SubnetId=subnet,
        AllocationId=eip,
        TagSpecifications=[
            {"ResourceType": "natgateway", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )["NatGateway"]["NatGatewayId"]
    return vpc, subnet, nat


def _route_via(ec2, table, nat):
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat)


def _nat_issues(aws, monkeypatch, days=3):
    """Run the check three days from now, so a freshly created gateway is not 'too new'."""
    from datetime import datetime, timedelta, timezone

    from aws_audit.checks import ec2 as mod

    later = datetime.now(timezone.utc) + timedelta(days=days)
    monkeypatch.setattr(mod, "_now", lambda: later)
    return list(mod.unused_nat_gateways(aws, REGION))


def test_nat_gateway_with_no_route_is_flagged(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    _, _, nat = _nat_stack(ec2)
    issues = _nat_issues(aws, monkeypatch)
    assert [i.resource for i in issues] == [f"{nat} (shared-nat)"]
    message = issues[0].message
    assert "no route table sends traffic to it" in message
    assert "public NAT gateway created" in message
    assert "release its Elastic IP (" in message  # the address is named, so it can be found
    assert "billed per hour and per GB" in message


def test_nat_gateway_routed_from_the_main_table_is_clean(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc, _, nat = _nat_stack(ec2)
    main = ec2.describe_route_tables(
        Filters=[
            {"Name": "vpc-id", "Values": [vpc]},
            {"Name": "association.main", "Values": ["true"]},
        ]
    )["RouteTables"][0]["RouteTableId"]
    _route_via(ec2, main, nat)
    assert _nat_issues(aws, monkeypatch) == []


def test_nat_gateway_routed_from_a_subnet_table_is_clean(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc, subnet, nat = _nat_stack(ec2)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    _route_via(ec2, table, nat)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    assert _nat_issues(aws, monkeypatch) == []


def test_nat_gateway_routed_only_from_an_unattached_table_is_flagged(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc, _, nat = _nat_stack(ec2)
    table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    _route_via(ec2, table, nat)  # the subnets that used it are gone; the table was left behind
    issues = _nat_issues(aws, monkeypatch)
    assert [i.resource for i in issues] == [f"{nat} (shared-nat)"]
    assert "attached to no subnet" in issues[0].message


def test_one_attached_table_is_enough_to_keep_the_gateway(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    vpc, subnet, nat = _nat_stack(ec2)
    for attach in (False, True):
        table = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
        _route_via(ec2, table, nat)
        if attach:
            ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    assert _nat_issues(aws, monkeypatch) == []


def test_new_and_deleted_nat_gateways_are_skipped(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    _nat_stack(ec2, "just-created")
    assert _nat_issues(aws, monkeypatch, days=0) == []  # under a day old: routes may be coming
    _, _, gone = _nat_stack(ec2, "removed")
    ec2.delete_nat_gateway(NatGatewayId=gone)
    flagged = [i.resource for i in _nat_issues(aws, monkeypatch)]
    assert len(flagged) == 1 and "just-created" in flagged[0]


def test_no_nat_gateways_means_no_findings(aws, monkeypatch):
    assert _nat_issues(aws, monkeypatch) == []


def test_stopped_since_reads_the_time_from_the_reason():
    from datetime import datetime, timezone

    from aws_audit.checks.ec2 import _stopped_since

    inst = {"StateTransitionReason": "User initiated (2026-12-01 08:30:15 GMT)"}
    assert _stopped_since(inst) == datetime(2026, 12, 1, 8, 30, 15, tzinfo=timezone.utc)
    # a shutdown from inside the guest carries no time, and a running instance has no reason
    reason = "Client.InstanceInitiatedShutdown: Instance initiated shutdown"
    assert _stopped_since({"StateTransitionReason": reason}) is None
    assert _stopped_since({"StateTransitionReason": ""}) is None
    assert _stopped_since({}) is None


def _stopped_with_eip(aws, tags=None):
    """A stopped instance that still holds an Elastic IP; returns (instance id, public ip)."""
    ec2 = aws.client("ec2", region_name=REGION)
    kwargs = {"TagSpecifications": [{"ResourceType": "instance", "Tags": tags}]} if tags else {}
    iid = ec2.run_instances(ImageId=AMI, MinCount=1, MaxCount=1, **kwargs)["Instances"][0][
        "InstanceId"
    ]
    addr = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(AllocationId=addr["AllocationId"], InstanceId=iid)
    ec2.stop_instances(InstanceIds=[iid])
    return iid, addr["PublicIp"]


def _days_later(monkeypatch, days):
    from datetime import datetime, timedelta, timezone

    from aws_audit.checks import ec2 as mod

    later = datetime.now(timezone.utc) + timedelta(days=days)
    monkeypatch.setattr(mod, "_now", lambda: later)
    return mod


def test_eip_on_long_stopped_instance_is_flagged(aws, monkeypatch):
    iid, ip = _stopped_with_eip(aws, [{"Key": "Name", "Value": "old-api"}])
    mod = _days_later(monkeypatch, 10)
    issues = list(mod.eip_on_stopped_instance(aws, REGION))
    assert [i.resource for i in issues] == [f"{iid} (old-api)"]
    assert ip in issues[0].message
    assert "after 10 days stopped" in issues[0].message
    assert "release it if the instance is not coming back" in issues[0].message


def test_eip_on_instance_stopped_for_a_weekend_is_not_flagged(aws, monkeypatch):
    _stopped_with_eip(aws)
    mod = _days_later(monkeypatch, 3)  # a long weekend of scheduled stops
    assert list(mod.eip_on_stopped_instance(aws, REGION)) == []


def test_eip_on_running_instance_and_stopped_instance_without_eip_are_ignored(aws, monkeypatch):
    ec2 = aws.client("ec2", region_name=REGION)
    running = _instance(ec2, "web")
    addr = ec2.allocate_address(Domain="vpc")
    ec2.associate_address(AllocationId=addr["AllocationId"], InstanceId=running)
    _stopped_instance(aws)  # stopped, but holds no Elastic IP
    mod = _days_later(monkeypatch, 30)
    assert list(mod.eip_on_stopped_instance(aws, REGION)) == []


def test_eip_on_stopped_scaling_group_instance_is_skipped(aws, monkeypatch):
    _stopped_with_eip(aws, [{"Key": "aws:autoscaling:groupName", "Value": "warm"}])
    mod = _days_later(monkeypatch, 30)
    assert list(mod.eip_on_stopped_instance(aws, REGION)) == []


def _role_profile(aws, name):
    iam = aws.client("iam", region_name=REGION)
    iam.create_role(
        RoleName=name, AssumeRolePolicyDocument='{"Version": "2012-10-17", "Statement": []}'
    )
    iam.create_instance_profile(InstanceProfileName=name)
    iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)


def test_instance_no_iam_profile(aws):
    from aws_audit.checks.ec2 import instance_no_iam_profile

    ec2 = aws.client("ec2", region_name=REGION)
    _role_profile(aws, "app-role")
    ec2.run_instances(ImageId=AMI, MinCount=1, MaxCount=1, IamInstanceProfile={"Name": "app-role"})
    bare = _instance(ec2, "legacy-admin")

    issues = list(instance_no_iam_profile(aws, REGION))
    assert [i.resource for i in issues] == [f"{bare} (legacy-admin)"]
    assert "SSM Session Manager" in issues[0].message


def test_instance_no_iam_profile_skips_stopped(aws):
    from aws_audit.checks.ec2 import instance_no_iam_profile

    ec2 = aws.client("ec2", region_name=REGION)
    iid = _instance(ec2, "paused")
    ec2.stop_instances(InstanceIds=[iid])
    assert list(instance_no_iam_profile(aws, REGION)) == []


def test_instance_no_iam_profile_groups_auto_scaling_members():
    from aws_audit.checks.ec2 import instance_no_iam_profile

    web = [{"Key": "aws:autoscaling:groupName", "Value": "web-asg"}]
    solo = [{"Key": "aws:autoscaling:groupName", "Value": "solo-asg"}]
    profile = {"Arn": "arn:aws:iam::111111111111:instance-profile/app"}
    stub = _StubSession(
        [
            {"InstanceId": "i-1", "Tags": web},
            {"InstanceId": "i-2", "Tags": web},
            {"InstanceId": "i-3", "Tags": solo},
            {"InstanceId": "i-4", "Tags": web, "IamInstanceProfile": profile},
            {"InstanceId": "i-5"},
        ]
    )

    issues = list(instance_no_iam_profile(stub, REGION))
    assert [i.resource for i in issues] == [
        "i-5",
        "autoscaling-group/solo-asg",
        "autoscaling-group/web-asg",
    ]
    assert issues[1].message.startswith("1 running instance has no IAM role")
    assert issues[2].message.startswith("2 running instances have no IAM role")
    assert stub.filters == [{"Name": "instance-state-name", "Values": ["running"]}]
