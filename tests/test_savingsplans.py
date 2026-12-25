import datetime as dt

from conftest import REGION

from aws_audit.checks.savingsplans import low_utilization

PLAN_ARN = "arn:aws:savingsplans::123456789012:savingsplan"
TODAY = dt.datetime.now(dt.timezone.utc).date()


def _plan(plan_id, commitment, used, family="t2", days_left=100, status="Active"):
    """One entry of SavingsPlansUtilizationDetails, in the shape Cost Explorer returns."""
    percent = 100 * used / commitment if commitment else 0
    end = TODAY + dt.timedelta(days=days_left)
    return {
        "SavingsPlanArn": f"{PLAN_ARN}/{plan_id}",
        "Utilization": {
            "TotalCommitment": f"{commitment:.2f}",
            "UsedCommitment": f"{used:.2f}",
            "UnusedCommitment": f"{commitment - used:.2f}",
            "UtilizationPercentage": f"{percent:.2f}",
        },
        "Attributes": {
            "SavingsPlansType": "EC2InstanceSavingsPlans",
            "InstanceFamily": family,
            "Region": "Asia Pacific (Mumbai)",
            "Status": status,
            "EndDateTime": f"{end.isoformat()}T06:33:54.000Z",
        },
    }


class _CostExplorerStub:
    """moto does not implement Savings Plans utilization, so serve the call directly."""

    def __init__(self, *pages):
        self.pages = pages  # one list of plans per response page
        self.calls = []

    def client(self, service, region_name):
        assert service == "ce"
        assert region_name == "us-east-1"  # Cost Explorer lives in one region
        return self

    def get_savings_plans_utilization_details(self, **params):
        self.calls.append(params)
        index = int(params.get("NextToken", "0"))
        page = {"SavingsPlansUtilizationDetails": self.pages[index]}
        if index + 1 < len(self.pages):
            page["NextToken"] = str(index + 1)
        return page


def _run(*pages):
    stub = _CostExplorerStub(*pages)
    return list(low_utilization(stub, REGION)), stub


def test_underused_plan_is_flagged_and_busy_ones_are_not():
    issues, _ = _run(
        [
            _plan("fully-used", 113.04, 113.04, family="t3"),  # 100%
            _plan("mostly-used", 100.00, 92.00, family="m6i"),  # 92%: normal slack
            _plan("barely-used", 100.00, 10.00),  # 10%: $90 unused over 30 days = $3 a day
            _plan("not-started", 0, 0),  # nothing committed in the window: skipped
        ]
    )
    assert [i.resource for i in issues] == ["barely-used"]
    assert issues[0].message == (
        "EC2 Instance Savings Plan for t2 in Asia Pacific (Mumbai) was only 10% used in the "
        "last 30 days: $90 of $100 committed spend went unused (about $90 a month). "
        f"It runs until {TODAY + dt.timedelta(days=100)} and cannot be cancelled, so about "
        "$300 more goes unused at this rate; move matching workloads onto the plan's "
        "instance family"
    )


def test_threshold_is_ninety_percent():
    issues, _ = _run([_plan("on-the-line", 100, 90), _plan("just-under", 100, 89.9)])
    assert [i.resource for i in issues] == ["just-under"]


def test_plan_that_is_not_active_is_skipped():
    issues, _ = _run([_plan("expired", 100, 5, status="Expired"), _plan("live", 100, 5)])
    assert [i.resource for i in issues] == ["live"]


def test_plan_without_end_date_or_attributes_still_reports():
    bare = _plan("bare", 100, 10)
    del bare["Attributes"]
    issues, _ = _run([bare])
    assert issues[0].message == (
        "Savings Plan was only 10% used in the last 30 days: $90 of $100 committed spend "
        "went unused (about $90 a month). It cannot be cancelled; move matching workloads "
        "onto the plan's instance family"
    )


def test_every_page_is_read():
    issues, stub = _run(
        [_plan("first", 100, 10)],
        [_plan("second", 100, 20)],
        [_plan("third", 100, 99)],
    )
    assert [i.resource for i in issues] == ["first", "second"]
    assert len(stub.calls) == 3
    assert "NextToken" not in stub.calls[0]
    assert stub.calls[2]["NextToken"] == "2"


def test_window_is_the_last_thirty_days_ending_today():
    _, stub = _run([])
    period = stub.calls[0]["TimePeriod"]
    start, end = (dt.date.fromisoformat(period[k]) for k in ("Start", "End"))
    assert end == TODAY
    assert (end - start).days == 30


def test_no_plans_means_no_findings():
    issues, _ = _run([])
    assert issues == []
