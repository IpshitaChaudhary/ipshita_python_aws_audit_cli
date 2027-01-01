"""Built-in checks. Importing a module registers its checks."""

from aws_audit.checks import (  # noqa: F401
    apprunner,
    autoscaling,
    budgets,
    cloudfront,
    cloudwatch,
    ec2,
    ecr,
    ecs,
    elbv2,
    iam,
    kms,
    lambda_,
    logging,
    logs,
    rds,
    s3,
    savingsplans,
    secretsmanager,
    sns,
    sqs,
)
