"""Command-line entry point: `aws-audit list-checks` and `aws-audit scan`."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from aws_audit import __version__
from aws_audit.models import CheckError, Severity
from aws_audit.output import (
    render_checks,
    render_json,
    render_markdown,
    render_sarif,
    render_table,
)
from aws_audit.registry import all_checks, select_checks
from aws_audit.runner import ScanResult, enabled_regions, merge_results, run_scan

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_USAGE = 2


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aws-audit", description="Audit an AWS account for common hardening gaps."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-checks", help="show every available check")

    scan = sub.add_parser("scan", help="run checks against an account")
    scan.add_argument(
        "--profile",
        action="append",
        dest="profiles",
        metavar="PROFILE",
        help="AWS named profile; repeat to scan several accounts in one run "
        "(default: normal boto3 lookup)",
    )
    where = scan.add_mutually_exclusive_group()
    where.add_argument(
        "--region",
        action="append",
        dest="regions",
        metavar="REGION",
        help="region to scan; repeat for more (default: the profile's region)",
    )
    where.add_argument("--all-regions", action="store_true", help="scan every enabled region")
    scan.add_argument(
        "--check",
        action="append",
        dest="checks",
        metavar="ID",
        help="check id or service prefix (e.g. ec2); repeat for more (default: all)",
    )
    scan.add_argument(
        "--skip-check",
        action="append",
        dest="skip_checks",
        metavar="ID",
        help="check id or service prefix to leave out; repeat for more",
    )
    scan.add_argument("--format", choices=["table", "json", "markdown", "sarif"], default="table")
    scan.add_argument(
        "--min-severity",
        default="low",
        metavar="SEVERITY",
        help="only show findings at or above this severity (default: low, i.e. all)",
    )
    scan.add_argument(
        "--fail-on",
        default="high",
        metavar="SEVERITY",
        help="exit 1 if any finding is at or above this severity, or 'none' (default: high)",
    )
    return parser


def _scan(args: argparse.Namespace) -> int:
    try:
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
        min_severity = Severity.parse(args.min_severity)
        checks = select_checks(args.checks, args.skip_checks)
    except ValueError as exc:
        print(f"aws-audit: {exc}", file=sys.stderr)
        return EXIT_USAGE

    profiles = args.profiles or [None]
    multi = len(profiles) > 1
    results = []
    for profile in profiles:
        try:
            session = boto3.Session(profile_name=profile)
            if args.all_regions:
                regions = enabled_regions(session)
            else:
                regions = args.regions or ([session.region_name] if session.region_name else [])
            if not regions:
                print(
                    f"aws-audit: no region set for profile {profile or 'default'}; "
                    "pass --region or --all-regions",
                    file=sys.stderr,
                )
                return EXIT_USAGE
            account = ""
            if multi:
                sts = session.client("sts", region_name=regions[0])
                account = sts.get_caller_identity()["Account"]
            results.append(run_scan(session, regions, checks, account=account))
        except (ClientError, BotoCoreError) as exc:
            if not multi:
                print(f"aws-audit: {exc}", file=sys.stderr)
                return EXIT_USAGE
            # one broken profile must not hide the other accounts' findings
            label = f"profile:{profile}"
            results.append(
                ScanResult(errors=[CheckError("credentials", "global", str(exc), label)])
            )
    result = merge_results(results)

    shown = ScanResult([f for f in result.findings if f.severity >= min_severity], result.errors)
    hidden = len(result.findings) - len(shown.findings)
    if hidden:
        print(f"aws-audit: {hidden} finding(s) below {min_severity} not shown", file=sys.stderr)
    renderers = {
        "table": render_table,
        "json": render_json,
        "markdown": render_markdown,
        "sarif": render_sarif,
    }
    print(renderers[args.format](shown))
    # --fail-on looks at every finding, so hiding output never hides a failure
    if fail_on is not None and any(f.severity >= fail_on for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    if args.command == "list-checks":
        print(render_checks(all_checks()))
        return EXIT_OK
    return _scan(args)


if __name__ == "__main__":
    raise SystemExit(main())
