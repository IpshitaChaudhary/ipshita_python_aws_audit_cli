"""The AWS account a boto3 session is signed in to."""

from __future__ import annotations

import boto3


def account_id(session: boto3.Session, region: str) -> str:
    """Account ID behind the session's credentials (one STS call)."""
    return session.client("sts", region_name=region).get_caller_identity()["Account"]
