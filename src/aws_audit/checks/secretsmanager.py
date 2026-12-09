"""Secrets Manager checks."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import datetime, timedelta, timezone

import boto3

from aws_audit.models import Issue, Severity
from aws_audit.registry import check

# A secret nobody has read for this long is probably left over.
NOT_READ_FOR = timedelta(days=90)


def _now() -> datetime:
    return datetime.now(timezone.utc)


@check(
    "secretsmanager.secret-unused",
    "Secrets Manager secrets are read by something",
    Severity.LOW,
)
def secret_unused(session: boto3.Session, region: str) -> Iterator[Issue]:
    """A secret that no application has read for 90 days is a leftover.

    It is a live credential nobody owns: it never gets rotated or reviewed,
    and it still shows up as valid if it leaks. It also bills every month.
    Secrets scheduled for deletion are skipped. A secret that was never read
    is judged from the day it was created.
    """
    sm = session.client("secretsmanager", region_name=region)
    cutoff = _now() - NOT_READ_FOR
    for page in sm.get_paginator("list_secrets").paginate():
        for sec in sorted(page["SecretList"], key=lambda s: s["Name"]):
            if sec.get("DeletedDate"):
                continue
            last = sec.get("LastAccessedDate")
            if (last or sec["CreatedDate"]) > cutoff:
                continue
            if last:
                msg = f"not read since {last:%Y-%m-%d}; nothing seems to use it any more"
            else:
                msg = f"never read since it was created on {sec['CreatedDate']:%Y-%m-%d}"
            yield Issue(f"secret/{sec['Name']}", msg)
