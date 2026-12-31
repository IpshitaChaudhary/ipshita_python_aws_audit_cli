"""EC2 and EBS checks."""

from __future__ import annotations

import re
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# Instances in these states can still be started or are running.
_LIVE_STATES = ["pending", "running", "stopping", "stopped"]


# A server stopped this long is probably forgotten, not paused.
STOPPED_FOR = timedelta(days=30)
_STOP_TIME = re.compile(r"\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) (?:GMT|UTC)\)")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _name(tags: list[dict] | None) -> str:
    return next((t["Value"] for t in tags or [] if t["Key"] == "Name"), "")


def _label(resource_id: str, tags: list[dict] | None) -> str:
    name = _name(tags)
    return f"{resource_id} ({name})" if name else resource_id


def _stopped_since(inst: dict) -> datetime | None:
    """When an instance was stopped, read from its state-transition reason.

    EC2 writes "User initiated (2026-01-02 03:04:05 GMT)" there. Returns None when
    the reason holds no time, for example an instance that was never stopped.
    """
    m = _STOP_TIME.search(inst.get("StateTransitionReason", ""))
    if not m:
        return None
    return datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)


@check(
    "ec2.ebs-default-encryption",
    "EBS encryption by default is enabled in the region",
    Severity.MEDIUM,
)
def ebs_default_encryption(session: boto3.Session, region: str) -> Iterator[Issue]:
    ec2 = session.client("ec2", region_name=region)
    if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        yield Issue(
            f"ebs-defaults/{region}",
            "EBS encryption by default is off, so new volumes and snapshot copies "
            "can be created unencrypted",
        )


@check("ec2.ebs-unencrypted-volume", "EBS volumes are encrypted", Severity.HIGH)
def unencrypted_volumes(session: boto3.Session, region: str) -> Iterator[Issue]:
    ec2 = session.client("ec2", region_name=region)
    for page in ec2.get_paginator("describe_volumes").paginate():
        for vol in page["Volumes"]:
            if vol.get("Encrypted"):
                continue
            attachments = vol.get("Attachments") or []
            where = f"attached to {attachments[0]['InstanceId']}" if attachments else "not attached"
            yield Issue(
                _label(vol["VolumeId"], vol.get("Tags")),
                f"{vol['Size']} GiB {vol['VolumeType']} volume is not encrypted ({where})",
            )


@check("ec2.imdsv2-not-required", "Instances require IMDSv2 (session tokens)", Severity.HIGH)
def imdsv2_not_required(session: boto3.Session, region: str) -> Iterator[Issue]:
    ec2 = session.client("ec2", region_name=region)
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": _LIVE_STATES}]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                opts = inst.get("MetadataOptions") or {}
                if opts.get("HttpEndpoint") == "disabled":
                    continue  # no metadata service at all, nothing to steal
                if opts.get("HttpTokens") != "required":
                    yield Issue(
                        _label(inst["InstanceId"], inst.get("Tags")),
                        "IMDSv1 is still allowed (HttpTokens is not 'required'); an SSRF bug "
                        "in the app could read the instance role's credentials",
                    )


@check("ec2.unattached-eip", "Elastic IPs are attached to something", Severity.LOW)
def unattached_eips(session: boto3.Session, region: str) -> Iterator[Issue]:
    ec2 = session.client("ec2", region_name=region)
    for addr in ec2.describe_addresses()["Addresses"]:
        if addr.get("AssociationId") or addr.get("NetworkInterfaceId"):
            continue
        yield Issue(
            _label(addr.get("AllocationId", addr.get("PublicIp", "?")), addr.get("Tags")),
            f"Elastic IP {addr.get('PublicIp')} is not attached; "
            "idle public IPv4 addresses are billed",
        )


@check("ec2.unattached-volume", "EBS volumes are attached to an instance", Severity.LOW)
def unattached_volumes(session: boto3.Session, region: str) -> Iterator[Issue]:
    ec2 = session.client("ec2", region_name=region)
    pages = ec2.get_paginator("describe_volumes").paginate(
        Filters=[{"Name": "status", "Values": ["available"]}]
    )
    for page in pages:
        for vol in page["Volumes"]:
            created = vol["CreateTime"].date().isoformat()
            yield Issue(
                _label(vol["VolumeId"], vol.get("Tags")),
                f"{vol['Size']} GiB {vol['VolumeType']} volume is not attached "
                f"(created {created}); it is billed until deleted",
            )


@check(
    "ec2.instance-stopped-long",
    "EC2 instances are not left stopped for weeks",
    Severity.LOW,
)
def instance_stopped_long(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A stopped instance stops costing for compute but not for its disks.

    The EBS volumes (and any Elastic IP) keep billing every day, and nobody
    patches or watches the server, so it is an unpatched machine that is one
    click from being started again. Stopped instances in an Auto Scaling group
    are skipped: a warm pool keeps them stopped on purpose.
    """
    ec2 = session.client("ec2", region_name=region)
    cutoff = _now() - STOPPED_FOR
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["stopped"]}]
    )
    for page in pages:
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                tags = inst.get("Tags") or []
                if any(t["Key"] == "aws:autoscaling:groupName" for t in tags):
                    continue
                stopped = _stopped_since(inst)
                if stopped is None:
                    continue
                if stopped <= cutoff:
                    days = (_now() - stopped).days
                    yield Issue(
                        _label(inst["InstanceId"], tags),
                        f"stopped for {days} days; its volumes are still billed "
                        "and it is not being patched",
                    )


# A base image this old has seen years of OS releases and security fixes.
# Servers stopped on a schedule (nights, weekends) are a normal saving; a week is not.
EIP_STOPPED_FOR = timedelta(days=7)
_EIP_CHUNK = 100  # instance ids per describe_instances call


@check(
    "ec2.eip-on-stopped-instance",
    "Elastic IPs are not held by instances stopped for a week or more",
    Severity.LOW,
)
def eip_on_stopped_instance(session: boto3.Session, region: str) -> Iterator[Issue]:
    """An Elastic IP keeps billing while the instance it is attached to is off.

    A public IPv4 address that AWS assigned on its own is released when the
    instance stops; an Elastic IP stays attached and is charged every hour.
    Only instances stopped for a week or more are flagged, so servers that are
    stopped each night or weekend are left alone. Auto Scaling instances are
    skipped, as a warm pool keeps them stopped on purpose.
    """
    ec2 = session.client("ec2", region_name=region)
    ips: dict[str, list[str]] = {}
    for addr in ec2.describe_addresses()["Addresses"]:
        if addr.get("InstanceId") and addr.get("PublicIp"):
            ips.setdefault(addr["InstanceId"], []).append(addr["PublicIp"])
    ids = sorted(ips)
    cutoff = _now() - EIP_STOPPED_FOR
    for start in range(0, len(ids), _EIP_CHUNK):
        pages = ec2.get_paginator("describe_instances").paginate(
            Filters=[
                {"Name": "instance-id", "Values": ids[start : start + _EIP_CHUNK]},
                {"Name": "instance-state-name", "Values": ["stopped"]},
            ]
        )
        for page in pages:
            for res in page["Reservations"]:
                for inst in res["Instances"]:
                    tags = inst.get("Tags") or []
                    if any(t["Key"] == "aws:autoscaling:groupName" for t in tags):
                        continue
                    stopped = _stopped_since(inst)
                    if stopped is None or stopped > cutoff:
                        continue
                    held = sorted(ips[inst["InstanceId"]])
                    noun = "Elastic IP" if len(held) == 1 else "Elastic IPs"
                    yield Issue(
                        _label(inst["InstanceId"], tags),
                        f"{noun} {', '.join(held)} still attached after "
                        f"{(_now() - stopped).days} days stopped; unlike an auto-assigned "
                        "address it is kept while the server is off, so it keeps billing; "
                        "release it if the instance is not coming back",
                    )


AMI_MAX_AGE = timedelta(days=730)
_AMI_CHUNK = 200  # image ids per describe_images call


def _ami_created(value: str) -> datetime:
    # CreationDate ends in "Z", which datetime.fromisoformat rejects before Python 3.11.
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _some(items: list[str], shown: int = 3) -> str:
    extra = len(items) - shown
    return ", ".join(items[:shown]) + (f" and {extra} more" if extra > 0 else "")


@check(
    "ec2.instance-old-ami",
    "Running instances are not built from very old base images",
    Severity.LOW,
)
def instance_old_ami(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Flag base images (AMIs) that are over two years old, or that cannot be found.

    A server can stay healthy on an old image if someone patches it in place, so
    this is a prompt to check, not proof of a problem. But an old image usually
    means an operating system that has gone out of support, and a server nobody
    has rebuilt in years. One issue per image, listing the instances on it.

    An image that cannot be found is reported too: it may be deleted, or no
    longer shared with this account, and either way an identical replacement
    server cannot be launched from it. Only running instances are looked at.
    """
    ec2 = session.client("ec2", region_name=region)
    users: dict[str, list[str]] = {}
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
    )
    for page in pages:
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                label = _label(inst["InstanceId"], inst.get("Tags"))
                users.setdefault(inst["ImageId"], []).append(label)

    # Filter instead of ImageIds: asking for a missing id raises for the whole call.
    found: dict[str, dict] = {}
    ids = sorted(users)
    for i in range(0, len(ids), _AMI_CHUNK):
        chunk = ids[i : i + _AMI_CHUNK]
        resp = ec2.describe_images(Filters=[{"Name": "image-id", "Values": chunk}])
        for image in resp["Images"]:
            found[image["ImageId"]] = image

    cutoff = _now() - AMI_MAX_AGE
    for image_id in ids:
        servers = users[image_id]
        count = f"{len(servers)} running instance{'s' if len(servers) != 1 else ''}"
        image = found.get(image_id)
        if image is None:
            yield Issue(
                image_id,
                "image no longer exists or is not shared with this account, so its age is "
                f"unknown and an identical replacement cannot be launched; used by {count} "
                f"({_some(servers)})",
            )
            continue
        created = _ami_created(image["CreationDate"])
        if created <= cutoff:
            name = image.get("Name", "")
            yield Issue(
                f"{image_id} ({name})" if name else image_id,
                f"base image is {(_now() - created).days:,} days old; used by {count} "
                f"({_some(servers)}). Check that its operating system is still supported "
                "and patched",
            )


# Ports that should never be reachable from the whole internet.
ADMIN_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "SQL Server",
    27017: "MongoDB",
    6379: "Redis",
    9200: "Elasticsearch",
}
_OPEN = ("0.0.0.0/0", "::/0")


def _covers(rule: dict, port: int) -> bool:
    if rule.get("IpProtocol") == "-1":  # all traffic
        return True
    lo, hi = rule.get("FromPort"), rule.get("ToPort")
    return lo is not None and hi is not None and lo <= port <= hi


@check(
    "ec2.sg-admin-port-open",
    "Security groups do not open admin or database ports to the internet",
    Severity.HIGH,
)
def sg_admin_ports(session: boto3.Session, region: str) -> Iterator[Issue]:
    ec2 = session.client("ec2", region_name=region)
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            for rule in sg.get("IpPermissions", []):
                sources = [r["CidrIp"] for r in rule.get("IpRanges", [])]
                sources += [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
                open_to = [c for c in sources if c in _OPEN]
                if not open_to:
                    continue
                ports = [f"{p} ({n})" for p, n in ADMIN_PORTS.items() if _covers(rule, p)]
                if ports:
                    yield Issue(
                        f"{sg['GroupId']} ({sg.get('GroupName', '')})",
                        f"{', '.join(ports)} open to {', '.join(open_to)}",
                        Severity.CRITICAL if rule.get("IpProtocol") == "-1" else None,
                    )


@check("ec2.snapshot-public", "EBS snapshots are not shared publicly", Severity.CRITICAL)
def public_snapshots(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A public snapshot can be copied into any AWS account, with all its data."""
    ec2 = session.client("ec2", region_name=region)
    for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
        for snap in page["Snapshots"]:
            perms = ec2.describe_snapshot_attribute(
                SnapshotId=snap["SnapshotId"], Attribute="createVolumePermission"
            )["CreateVolumePermissions"]
            if any(p.get("Group") == "all" for p in perms):
                yield Issue(
                    _label(snap["SnapshotId"], snap.get("Tags")),
                    f"{snap['VolumeSize']} GiB snapshot can be restored by any AWS account; "
                    "remove the public permission",
                )


# How many live instances one key pair may open before it counts as "shared".
SHARED_KEY_PAIR_MIN_INSTANCES = 3


@check(
    "ec2.shared-key-pair",
    "One SSH key pair does not open many instances",
    Severity.MEDIUM,
)
def shared_key_pairs(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A key pair launched on many instances is a shared password for all of them.

    Everyone who ever got the .pem can still log in everywhere, and removing one
    person's access means replacing the key on every instance. Per-person users,
    EC2 Instance Connect or SSM Session Manager avoid that.
    """
    ec2 = session.client("ec2", region_name=region)
    by_key: dict[str, list[str]] = {}
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": _LIVE_STATES}]
    )
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                if inst.get("KeyName"):
                    label = _name(inst.get("Tags")) or inst["InstanceId"]
                    by_key.setdefault(inst["KeyName"], []).append(label)
    for key, instances in sorted(by_key.items()):
        if len(instances) < SHARED_KEY_PAIR_MIN_INSTANCES:
            continue
        shown = ", ".join(sorted(instances)[:5])
        more = f" and {len(instances) - 5} more" if len(instances) > 5 else ""
        yield Issue(
            f"key-pair/{key}",
            f"launched on {len(instances)} instances ({shown}{more}); anyone holding this "
            "private key can log in to all of them, and revoking one person means "
            "rotating it everywhere",
        )


@check(
    "ec2.instance-no-iam-profile",
    "Running instances have an IAM role attached",
    Severity.LOW,
)
def instance_no_iam_profile(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A server with no instance profile usually cannot use SSM Session Manager.

    Without a role the only way in is SSH, and anything on the server that calls AWS needs
    access keys stored on its disk. Systems Manager can also manage an instance without a role
    when Default Host Management Configuration is on; this check does not look at that setting,
    so the message says so. Auto Scaling members are reported once per group, because the fix is
    one change in the launch template, not one per instance.
    """
    ec2 = session.client("ec2", region_name=region)
    pages = ec2.get_paginator("describe_instances").paginate(
        Filters=[{"Name": "instance-state-name", "Values": ["running"]}]
    )
    by_group: dict[str, int] = {}
    for page in pages:
        for reservation in page["Reservations"]:
            for inst in reservation["Instances"]:
                if inst.get("IamInstanceProfile"):
                    continue
                group = next(
                    (
                        t["Value"]
                        for t in inst.get("Tags") or []
                        if t["Key"] == "aws:autoscaling:groupName"
                    ),
                    None,
                )
                if group:
                    by_group[group] = by_group.get(group, 0) + 1
                    continue
                yield Issue(
                    _label(inst["InstanceId"], inst.get("Tags")),
                    "no IAM role attached, so SSM Session Manager cannot reach it unless Default "
                    "Host Management Configuration is on (people log in over SSH instead), and "
                    "any AWS call from it needs access keys stored on disk",
                )
    for group, count in sorted(by_group.items()):
        noun = "instance has" if count == 1 else "instances have"
        yield Issue(
            f"autoscaling-group/{group}",
            f"{count} running {noun} no IAM role attached; add an instance profile to the "
            "launch template (SSM Session Manager cannot reach them otherwise, unless Default "
            "Host Management Configuration is on)",
        )


def _security_groups_in_use(session: boto3.Session, region: str) -> set[str]:
    """Group ids that something depends on, even while it has no network interface.

    Network interfaces cover everything running (instances, load balancers, databases,
    VPC Lambdas and endpoints). Launch templates, launch configurations and ECS services
    can name a group while scaled to zero, so they are read too. Every launch template
    version counts, because a scaling group may be pinned to an old one.
    """
    ec2 = session.client("ec2", region_name=region)
    used: set[str] = set()
    for page in ec2.get_paginator("describe_network_interfaces").paginate():
        for eni in page["NetworkInterfaces"]:
            used.update(g["GroupId"] for g in eni.get("Groups", []))
    for page in ec2.get_paginator("describe_launch_templates").paginate():
        for template in page["LaunchTemplates"]:
            versions = ec2.get_paginator("describe_launch_template_versions").paginate(
                LaunchTemplateId=template["LaunchTemplateId"]
            )
            for version_page in versions:
                for version in version_page["LaunchTemplateVersions"]:
                    data = version["LaunchTemplateData"]
                    used.update(data.get("SecurityGroupIds", []))
                    for nic in data.get("NetworkInterfaces", []):
                        used.update(nic.get("Groups", []))
    autoscaling = session.client("autoscaling", region_name=region)
    for page in autoscaling.get_paginator("describe_launch_configurations").paginate():
        for config in page["LaunchConfigurations"]:
            used.update(config.get("SecurityGroups", []))
    ecs = session.client("ecs", region_name=region)
    for cluster_page in ecs.get_paginator("list_clusters").paginate():
        for cluster in cluster_page["clusterArns"]:
            for service_page in ecs.get_paginator("list_services").paginate(cluster=cluster):
                arns = service_page["serviceArns"]
                for i in range(0, len(arns), 10):
                    described = ecs.describe_services(cluster=cluster, services=arns[i : i + 10])
                    for service in described["services"]:
                        awsvpc = service.get("networkConfiguration", {}).get(
                            "awsvpcConfiguration", {}
                        )
                        used.update(awsvpc.get("securityGroups", []))
    return used


@check(
    "ec2.security-group-unused",
    "Security groups are attached to something or referenced by a rule",
    Severity.LOW,
)
def unused_security_groups(session: boto3.Session, region: str) -> Iterator[Issue]:
    """Old stacks leave their security groups behind, and they pile up by the dozen.

    Free to keep, but each one is a rule set nobody owns, and a stale group can be
    attached to a new resource by mistake. A group counts as used when a network
    interface, a launch template version, a launch configuration or an ECS service
    names it, or when another group's rules reference it (a rule that points a
    group at itself does not count). A group that only another unused group
    references is therefore reported on the next run, once the first one is
    deleted. `default` groups cannot be deleted and are skipped.

    Not seen, so confirm before deleting: a VPC Lambda that went Inactive after a
    long idle (its network interfaces are reclaimed), and groups named only in
    infrastructure code that has not been applied yet.
    """
    ec2 = session.client("ec2", region_name=region)
    groups = [
        sg
        for page in ec2.get_paginator("describe_security_groups").paginate()
        for sg in page["SecurityGroups"]
    ]
    used = _security_groups_in_use(session, region)
    for sg in groups:
        for rule in sg.get("IpPermissions", []) + sg.get("IpPermissionsEgress", []):
            used.update(
                pair["GroupId"]
                for pair in rule.get("UserIdGroupPairs", [])
                if pair["GroupId"] != sg["GroupId"]
            )
    for sg in groups:
        if sg["GroupName"] == "default" or sg["GroupId"] in used:
            continue
        yield Issue(
            _label(sg["GroupId"], [{"Key": "Name", "Value": sg["GroupName"]}]),
            f"security group in {sg['VpcId']} is not used by any network interface or "
            "launch template and no other group's rules reference it",
        )


# A gateway this young may still be waiting for its routes (console or Terraform in progress).
NAT_MIN_AGE = timedelta(days=1)


def _nat_routes(ec2) -> tuple[set[str], set[str]]:
    """NAT gateway ids named by a route: (in any route table, in a table something uses)."""
    routed: set[str] = set()
    in_use: set[str] = set()
    for page in ec2.get_paginator("describe_route_tables").paginate():
        for table in page["RouteTables"]:
            used = any(
                a.get("Main") or a.get("SubnetId") or a.get("GatewayId")
                for a in table.get("Associations", [])
                if a.get("AssociationState", {}).get("State", "associated") == "associated"
            )
            for route in table["Routes"]:
                if nat_id := route.get("NatGatewayId"):
                    routed.add(nat_id)
                    if used:
                        in_use.add(nat_id)
    return routed, in_use


@check("ec2.nat-gateway-unused", "NAT gateways are reached by a route", Severity.LOW)
def unused_nat_gateways(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A NAT gateway bills every hour, plus per GB, whether or not anything uses it.

    A cleanup that removes the servers or subnets behind a gateway usually leaves
    the gateway (and its Elastic IP) running. Flags an available gateway when no
    route table sends traffic to it, or when the only tables that do are attached
    to nothing: no subnet, no gateway, and not the VPC's main table. A gateway
    younger than a day is skipped.

    Use is judged by routes, not by traffic: a gateway that serves private subnets
    for a rarely-run job can look idle in the metrics for weeks and still be needed.

    Not seen: a route table that is attached to a subnet nothing runs in still counts
    as use, so an empty stack behind a routed gateway is not reported.
    """
    ec2 = session.client("ec2", region_name=region)
    gateways = [
        gw
        for page in ec2.get_paginator("describe_nat_gateways").paginate(
            Filter=[{"Name": "state", "Values": ["available"]}]
        )
        for gw in page["NatGateways"]
        if gw["State"] == "available"
    ]
    if not gateways:
        return
    routed, in_use = _nat_routes(ec2)
    cutoff = _now() - NAT_MIN_AGE
    for gw in gateways:
        nat_id = gw["NatGatewayId"]
        if nat_id in in_use or gw["CreateTime"] > cutoff:
            continue
        why = (
            "the only route tables that point at it are attached to no subnet"
            if nat_id in routed
            else "no route table sends traffic to it"
        )
        kind = gw.get("ConnectivityType", "public")
        addresses = [a["PublicIp"] for a in gw.get("NatGatewayAddresses", []) if a.get("PublicIp")]
        if addresses:
            end = (
                f"delete it, then release its Elastic IP ({', '.join(addresses)}); deleting "
                "the gateway leaves the address allocated and billed"
            )
        else:
            end = "delete it"
        yield Issue(
            _label(nat_id, gw.get("Tags")),
            f"{kind} NAT gateway created {gw['CreateTime'].date().isoformat()}: {why}, yet it "
            f"is billed per hour and per GB processed; {end}",
        )
