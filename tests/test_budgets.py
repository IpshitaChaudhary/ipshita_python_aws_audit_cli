from conftest import REGION

from aws_audit.checks import budgets as budget_checks


def test_no_budget_is_reported(aws):
    issues = list(budget_checks.no_budgets(aws, REGION))
    assert len(issues) == 1
    assert issues[0].resource == "123456789012"
    assert "no AWS Budget exists" in issues[0].message


def test_existing_budget_passes(aws):
    aws.client("budgets", region_name="us-east-1").create_budget(
        AccountId="123456789012",
        Budget={
            "BudgetName": "daily-cap",
            "BudgetType": "COST",
            "TimeUnit": "DAILY",
            "BudgetLimit": {"Amount": "50", "Unit": "USD"},
        },
    )
    assert list(budget_checks.no_budgets(aws, REGION)) == []
