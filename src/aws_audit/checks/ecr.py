"""Amazon ECR checks."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

import boto3
from botocore.exceptions import ClientError

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# A repository with a handful of images is harmless. The leak is one that grows with
# every build and is never trimmed, so small repositories are left alone.
MIN_IMAGES = 20

_GIB = 1024**3


def _has_lifecycle_policy(ecr: Any, name: str) -> bool:
    try:
        ecr.get_lifecycle_policy(repositoryName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LifecyclePolicyNotFoundException":
            return False
        raise
    return True


def _image_totals(ecr: Any, name: str) -> tuple[int, int]:
    """Number of images in the repository and their total size in bytes."""
    count = size = 0
    for page in ecr.get_paginator("describe_images").paginate(repositoryName=name):
        for image in page["imageDetails"]:
            count += 1
            size += image.get("imageSizeInBytes", 0)
    return count, size


@check(
    "ecr.no-lifecycle-policy",
    "Large ECR repositories have a lifecycle policy",
    Severity.LOW,
)
def no_lifecycle_policy(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A pipeline that pushes an image on every deploy fills a repository for ever.

    Storage is billed per GB-month, so old builds nobody will roll back to keep
    costing money. Only repositories with more than MIN_IMAGES images are reported.
    Any lifecycle policy passes: whether its rules actually expire anything is not
    judged.
    """
    ecr = session.client("ecr", region_name=region)
    for page in ecr.get_paginator("describe_repositories").paginate():
        for repo in page["repositories"]:
            name = repo["repositoryName"]
            if _has_lifecycle_policy(ecr, name):
                continue
            count, size = _image_totals(ecr, name)
            if count <= MIN_IMAGES:
                continue
            yield Issue(
                name,
                f"no lifecycle policy and {count} images, {size / _GIB:.1f} GiB counted per "
                "image (layers shared between images are stored and billed once, so the bill "
                "is lower). Add a rule that expires untagged images and keeps only the most "
                "recent tagged ones",
            )
