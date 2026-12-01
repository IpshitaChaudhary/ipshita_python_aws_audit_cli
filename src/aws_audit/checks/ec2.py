"""EC2 and EBS checks."""

from __future__ import annotations

from collections.abc import Iterator

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# Instances in these states can still be started or are running.
_LIVE_STATES = ["pending", "running", "stopping", "stopped"]


def _name(tags: list[dict] | None) -> str:
    return next((t["Value"] for t in tags or [] if t["Key"] == "Name"), "")


def _label(resource_id: str, tags: list[dict] | None) -> str:
    name = _name(tags)
    return f"{resource_id} ({name})" if name else resource_id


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
