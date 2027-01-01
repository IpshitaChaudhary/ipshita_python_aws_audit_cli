from conftest import REGION

from aws_audit.account import account_id


def test_account_id_is_the_callers_account(aws):
    assert account_id(aws, REGION) == "123456789012"
