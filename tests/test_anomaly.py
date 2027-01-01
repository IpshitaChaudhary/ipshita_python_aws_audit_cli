from conftest import REGION

from aws_audit.checks.anomaly import anomaly_detection_silent

MONITOR = "arn:aws:ce::123456789012:anomalymonitor"


def _monitor(name):
    return {"MonitorName": name, "MonitorArn": f"{MONITOR}/{name}", "MonitorType": "DIMENSIONAL"}


def _subscription(*monitors, subscribers=1):
    return {
        "SubscriptionName": "alerts",
        "MonitorArnList": [f"{MONITOR}/{m}" for m in monitors],
        "Subscribers": [
            {"Address": f"person{i}@example.com", "Type": "EMAIL"} for i in range(subscribers)
        ],
    }


class _Session:
    """moto does not implement Cost Anomaly Detection, so serve the calls directly.

    `monitors` and `subscriptions` are lists of response pages.
    """

    def __init__(self, monitors=(), subscriptions=()):
        self.monitors = monitors
        self.subscriptions = subscriptions
        self.region_used = None

    def client(self, service, region_name=None):
        if service == "sts":
            return self
        assert service == "ce"
        self.region_used = region_name
        return self

    def get_caller_identity(self):
        return {"Account": "123456789012"}

    @staticmethod
    def _page(pages, key, params):
        index = int(params.get("NextPageToken", "0"))
        page = {key: pages[index]}
        if index + 1 < len(pages):
            page["NextPageToken"] = str(index + 1)
        return page

    def get_anomaly_monitors(self, **params):
        return self._page(self.monitors, "AnomalyMonitors", params)

    def get_anomaly_subscriptions(self, **params):
        return self._page(self.subscriptions, "AnomalySubscriptions", params)


def _run(session):
    return list(anomaly_detection_silent(session, REGION))


def test_account_without_a_monitor_is_reported():
    session = _Session(monitors=[[]])
    issues = _run(session)
    assert [i.resource for i in issues] == ["123456789012"]
    assert "no Cost Anomaly Detection monitor exists" in issues[0].message
    assert session.region_used == "us-east-1"  # Cost Explorer lives in one region


def test_monitor_with_a_subscriber_passes():
    session = _Session(
        monitors=[[_monitor("services")]], subscriptions=[[_subscription("services")]]
    )
    assert _run(session) == []


def test_monitor_nobody_reads_is_reported():
    session = _Session(
        monitors=[[_monitor("services"), _monitor("teams")]],
        subscriptions=[[_subscription("services")]],
    )
    issues = _run(session)
    assert [i.resource for i in issues] == ["teams"]
    assert "go to nobody" in issues[0].message


def test_subscription_without_subscribers_does_not_count():
    session = _Session(
        monitors=[[_monitor("services")]],
        subscriptions=[[_subscription("services", subscribers=0)]],
    )
    assert [i.resource for i in _run(session)] == ["services"]


def test_monitor_with_no_subscription_at_all_is_reported():
    session = _Session(monitors=[[_monitor("services")]], subscriptions=[[]])
    assert [i.resource for i in _run(session)] == ["services"]


def test_paged_monitors_and_subscriptions_are_all_read():
    session = _Session(
        monitors=[[_monitor("a")], [_monitor("b")]],
        subscriptions=[[_subscription("a")], [_subscription("b")]],
    )
    assert _run(session) == []
