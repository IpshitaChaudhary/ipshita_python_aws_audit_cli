import hashlib
import json

import pytest
from botocore.exceptions import ClientError

from aws_audit import registry
from aws_audit.cli import main
from aws_audit.models import Issue, Severity
from aws_audit.output import render_json, render_markdown, render_sarif, render_table
from aws_audit.registry import Check
from aws_audit.runner import enabled_regions, merge_results, run_scan


def _fake(check_id, severity=Severity.MEDIUM, scope="regional", issues=(), error=None):
    def func(session, region):
        if error:
            raise error
        yield from (Issue(f"{r}-{region}", m) for r, m in issues)

    return Check(check_id, "fake", severity, scope, func)


def test_severity_parse_and_order():
    assert Severity.parse("High") is Severity.HIGH
    assert Severity.CRITICAL > Severity.LOW
    with pytest.raises(ValueError, match="unknown severity"):
        Severity.parse("urgent")


def test_duplicate_check_id_rejected(monkeypatch):
    monkeypatch.setattr(registry, "_REGISTRY", {})
    registry.check("x.one", "t", Severity.LOW)(lambda s, r: [])
    with pytest.raises(ValueError, match="duplicate"):
        registry.check("x.one", "t", Severity.LOW)(lambda s, r: [])


def test_select_checks_by_prefix_and_unknown(monkeypatch):
    fakes = {c.id: c for c in (_fake("ec2.a"), _fake("ec2.b"), _fake("s3.a"))}
    monkeypatch.setattr(registry, "_REGISTRY", fakes)
    monkeypatch.setattr(registry, "_load_builtin_checks", lambda: None)
    assert [c.id for c in registry.select_checks(["ec2"])] == ["ec2.a", "ec2.b"]
    assert [c.id for c in registry.select_checks(["s3.a"])] == ["s3.a"]
    assert len(registry.select_checks(None)) == 3
    with pytest.raises(ValueError, match="unknown check"):
        registry.select_checks(["rds"])


def test_select_checks_skip(monkeypatch):
    fakes = {c.id: c for c in (_fake("ec2.a"), _fake("ec2.b"), _fake("s3.a"))}
    monkeypatch.setattr(registry, "_REGISTRY", fakes)
    monkeypatch.setattr(registry, "_load_builtin_checks", lambda: None)
    assert [c.id for c in registry.select_checks(None, ["ec2.b"])] == ["ec2.a", "s3.a"]
    assert [c.id for c in registry.select_checks(["ec2"], ["ec2.a"])] == ["ec2.b"]
    assert [c.id for c in registry.select_checks(None, ["ec2"])] == ["s3.a"]
    with pytest.raises(ValueError, match="unknown check"):
        registry.select_checks(None, ["ec2.typo"])


def test_runner_regional_global_and_errors():
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Describe")
    checks = [
        _fake("r.one", issues=[("vol", "bad")]),
        _fake("g.one", Severity.HIGH, scope="global", issues=[("bucket", "open")]),
        _fake("r.denied", error=denied),
    ]
    result = run_scan(None, ["eu-west-1", "us-east-1"], checks)

    assert [(f.check_id, f.region) for f in result.findings] == [
        ("g.one", "global"),  # highest severity first
        ("r.one", "eu-west-1"),
        ("r.one", "us-east-1"),
    ]
    # the global check is called once, with the first region for its endpoint
    assert result.findings[0].resource == "bucket-eu-west-1"
    assert [(e.check_id, e.region) for e in result.errors] == [
        ("r.denied", "eu-west-1"),
        ("r.denied", "us-east-1"),
    ]


def test_runner_needs_a_region():
    with pytest.raises(ValueError, match="at least one region"):
        run_scan(None, [], [_fake("r.one")])


def test_enabled_regions_are_sorted_and_include_the_common_ones(aws):
    regions = enabled_regions(aws)
    assert regions == sorted(regions)
    assert {"eu-west-1", "us-east-1"} <= set(regions)


def test_render_table_and_json():
    result = run_scan(None, ["eu-west-1"], [_fake("r.one", issues=[("vol", "bad")])])
    table = render_table(result)
    assert "r.one" in table and "1 finding(s): 1 medium" in table
    assert json.loads(render_json(result))["findings"][0]["severity"] == "medium"


def test_render_markdown_sorts_worst_first_and_escapes_pipes():
    checks = [
        _fake("r.low", issues=[("vol", "minor")]),
        _fake("r.bad", Severity.CRITICAL, issues=[("bucket|x", "very bad")]),
    ]
    md = render_markdown(run_scan(None, ["eu-west-1"], checks))
    rows = [line for line in md.splitlines() if line.startswith("| ") and "`" in line]
    assert rows[0].startswith("| critical | `r.bad`")
    assert r"bucket\|x" in rows[0]
    assert "**2 finding(s):** 1 critical, 1 medium" in md


def test_render_markdown_empty():
    md = render_markdown(run_scan(None, ["eu-west-1"], []))
    assert "no findings" in md and "| Severity" not in md


def test_render_sarif_rules_results_and_fingerprints():
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "Describe")
    checks = [
        _fake("r.bad", Severity.CRITICAL, issues=[("bucket", "open"), ("vol", "open too")]),
        _fake("r.low", Severity.LOW, issues=[("log", "minor")]),
        _fake("r.denied", error=denied),
    ]
    sarif = json.loads(render_sarif(run_scan(None, ["eu-west-1"], checks)))
    run = sarif["runs"][0]

    assert sarif["version"] == "2.1.0"
    assert [r["id"] for r in run["tool"]["driver"]["rules"]] == ["r.bad", "r.low"]
    levels = {(r["ruleId"], r["level"]) for r in run["results"]}
    assert levels == {("r.bad", "error"), ("r.low", "note")}
    for r in run["results"]:
        assert run["tool"]["driver"]["rules"][r["ruleIndex"]]["id"] == r["ruleId"]
        assert r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].startswith("aws/")
    prints = [r["partialFingerprints"]["awsAuditFinding/v1"] for r in run["results"]]
    assert len(set(prints)) == 3  # one per resource, stable across runs
    assert run["invocations"][0]["executionSuccessful"] is False
    assert "r.denied" in run["invocations"][0]["toolExecutionNotifications"][0]["message"]["text"]


def test_render_sarif_empty_is_valid():
    run = json.loads(render_sarif(run_scan(None, ["eu-west-1"], [])))["runs"][0]
    assert run["results"] == [] and run["tool"]["driver"]["rules"] == []
    assert run["invocations"][0]["executionSuccessful"] is True


def test_cli_list_checks_and_bad_input(capsys):
    assert main(["list-checks"]) == 0
    assert "CHECK" in capsys.readouterr().out
    assert main(["scan", "--region", "eu-west-1", "--fail-on", "urgent"]) == 2
    assert main(["scan", "--region", "eu-west-1", "--check", "nope"]) == 2


def test_runner_labels_account_and_merge_sorts_across_accounts():
    checks = [_fake("r.one", issues=[("vol", "bad")])]
    dev = run_scan(None, ["eu-west-1"], checks, account="111111111111")
    prod = run_scan(None, ["eu-west-1"], checks, account="222222222222")
    merged = merge_results([prod, dev])
    assert [f.account for f in merged.findings] == ["111111111111", "222222222222"]
    assert merged.findings[0].to_dict()["account"] == "111111111111"


def test_single_account_dict_has_no_account_key():
    result = run_scan(None, ["eu-west-1"], [_fake("r.one", issues=[("vol", "bad")])])
    assert "account" not in result.findings[0].to_dict()


class _FakeSts:
    def __init__(self, account):
        self.account = account

    def get_caller_identity(self):
        return {"Account": self.account}


class _FakeSession:
    ACCOUNTS = {"dev": "111111111111", "prod": "222222222222"}

    def __init__(self, profile_name=None):
        from botocore.exceptions import ProfileNotFound

        if profile_name not in self.ACCOUNTS:
            raise ProfileNotFound(profile=profile_name)
        self.account = self.ACCOUNTS[profile_name]
        self.region_name = "eu-west-1"

    def client(self, service, region_name=None):
        return _FakeSts(self.account)


def test_cli_scans_several_profiles(monkeypatch, capsys):
    import aws_audit.cli as cli

    monkeypatch.setattr(cli.boto3, "Session", _FakeSession)
    monkeypatch.setattr(cli, "select_checks", lambda *_: [_fake("r.one", issues=[("vol", "bad")])])
    code = main(
        [
            "scan",
            "--profile",
            "dev",
            "--profile",
            "prod",
            "--profile",
            "gone",
            "--format",
            "json",
            "--fail-on",
            "none",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert [f["account"] for f in out["findings"]] == ["111111111111", "222222222222"]
    assert out["errors"][0]["check_id"] == "credentials"
    assert out["errors"][0]["account"] == "profile:gone"


def test_cli_single_profile_failure_is_usage_error(monkeypatch, capsys):
    import aws_audit.cli as cli

    monkeypatch.setattr(cli.boto3, "Session", _FakeSession)
    assert main(["scan", "--profile", "gone"]) == 2
    assert "gone" in capsys.readouterr().err


def test_cli_all_regions_scans_every_enabled_region(monkeypatch, capsys):
    import aws_audit.cli as cli

    monkeypatch.setattr(cli.boto3, "Session", _FakeSession)
    monkeypatch.setattr(cli, "enabled_regions", lambda session: ["eu-west-1", "us-east-1"])
    monkeypatch.setattr(cli, "select_checks", lambda *_: [_fake("r.one", issues=[("vol", "bad")])])
    code = main(
        ["scan", "--profile", "dev", "--all-regions", "--format", "json", "--fail-on", "none"]
    )
    out = json.loads(capsys.readouterr().out)
    assert code == 0
    assert [f["region"] for f in out["findings"]] == ["eu-west-1", "us-east-1"]


def test_cli_without_a_region_is_a_usage_error(monkeypatch, capsys):
    import aws_audit.cli as cli

    class NoRegion(_FakeSession):
        def __init__(self, profile_name=None):
            super().__init__(profile_name)
            self.region_name = None

    monkeypatch.setattr(cli.boto3, "Session", NoRegion)
    assert main(["scan", "--profile", "dev"]) == 2
    assert "no region set for profile dev" in capsys.readouterr().err


def _two_accounts():
    checks = [_fake("r.one", issues=[("vol-1", "bad")])]
    return merge_results(
        [
            run_scan(None, ["eu-west-1"], checks, account="111111111111"),
            run_scan(None, ["eu-west-1"], checks, account="222222222222"),
        ]
    )


def test_outputs_show_account_only_for_multi_account_scans():
    single = run_scan(None, ["eu-west-1"], [_fake("r.one", issues=[("vol-1", "bad")])])
    assert "ACCOUNT" not in render_table(single)
    assert "Account" not in render_markdown(single)

    multi = _two_accounts()
    table = render_table(multi)
    assert "ACCOUNT" in table and "111111111111" in table and "222222222222" in table
    md = render_markdown(multi)
    assert "| Severity | Check | Account | Region |" in md
    assert "| `r.one` | 111111111111 | eu-west-1 |" in md


def test_sarif_keeps_accounts_apart_and_single_account_stable():
    single = json.loads(
        render_sarif(run_scan(None, ["eu-west-1"], [_fake("r.one", issues=[("vol-1", "bad")])]))
    )
    single_fp = single["runs"][0]["results"][0]["partialFingerprints"]["awsAuditFinding/v1"]
    assert single_fp == hashlib.sha256(b"r.one|eu-west-1|vol-1-eu-west-1").hexdigest()

    results = json.loads(render_sarif(_two_accounts()))["runs"][0]["results"]
    fps = {r["partialFingerprints"]["awsAuditFinding/v1"] for r in results}
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in results]
    assert len(fps) == 2
    assert uris == ["aws/111111111111/eu-west-1/r.one", "aws/222222222222/eu-west-1/r.one"]
