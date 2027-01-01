# ipshita_python_aws_audit_cli

[![ci](https://github.com/IpshitaChaudhary/ipshita_python_aws_audit_cli/actions/workflows/ci.yml/badge.svg)](https://github.com/IpshitaChaudhary/ipshita_python_aws_audit_cli/actions/workflows/ci.yml)

`aws-audit` is a small Python CLI that scans an AWS account for common hardening gaps
and prints them as a table, JSON, Markdown or SARIF. It only calls read-only APIs (`Describe*`, `List*`, `Get*`),
so it is safe to run against production.

## Checks

| Check | Default severity | Scope | Finds |
|---|---|---|---|
| `ec2.ebs-default-encryption` | medium | region | EBS encryption by default is off |
| `ec2.ebs-unencrypted-volume` | high | region | unencrypted EBS volumes (size, type, attached instance) |
| `ec2.imdsv2-not-required` | high | region | instances that still allow IMDSv1 |
| `ec2.instance-no-iam-profile` | low | region | Running instances with no IAM role: SSM Session Manager cannot reach them (unless Default Host Management Configuration is on, which this check does not look at) and any AWS call needs access keys on the disk; Auto Scaling members are reported once per group |
| `ec2.instance-stopped-long` | low | region | Instances stopped for over 30 days: their volumes still bill and nobody patches them (Auto Scaling warm-pool instances skipped) |
| `ec2.eip-on-stopped-instance` | low | region | Elastic IPs still attached to instances stopped for 7 days or more: the address bills every hour while the server is off (nightly and weekend stops are not flagged; Auto Scaling instances skipped) |
| `ec2.instance-old-ami` | low | region | Running instances whose base image (AMI) is over two years old or can no longer be found; one line per image with its instances |
| `s3.public-access` | high | global | Block Public Access gaps; **critical** when a bucket policy is public and not blocked |
| `s3.public-acl-risk` | high | global | Buckets with ACLs enabled where a public ACL would be served; **medium** when new public ACLs are already rejected |
| `secretsmanager.secret-unused` | low | region | Secrets not read for 90 days (or never read since creation): leftover live credentials nobody owns that still bill monthly |
| `ec2.unattached-eip` | low | region | Elastic IPs not attached to anything (billed while idle) |
| `ec2.unattached-volume` | low | region | EBS volumes in `available` state (billed while idle) |
| `ec2.security-group-unused` | low | region | Security groups that no network interface, launch template version, launch configuration, ECS service or other group's rule uses: leftovers of old stacks that pile up (`default` groups skipped). Confirm before deleting: an idle VPC Lambda has no network interface |
| `ec2.nat-gateway-unused` | low | region | Available NAT gateways that no route table sends traffic to, or that only unattached route tables point at (no subnet, no gateway, not the main table). A gateway bills per hour and per GB whether or not it is used; judged by routes, not traffic, and gateways under a day old are skipped |
| `ec2.snapshot-public` | critical | region | EBS snapshots any AWS account can restore |
| `ec2.shared-key-pair` | medium | region | one key pair launched on 3+ instances: a shared login that is hard to revoke when someone leaves |
| `ec2.sg-admin-port-open` | high | region | SSH, RDP or database ports open to `0.0.0.0/0` or `::/0`; **critical** for all-traffic rules |
| `cloudtrail.region-not-logged` | high | region | no trail, or no *logging* trail, covers the region |
| `config.recorder-off` | medium | region | AWS Config recorder missing or stopped |
| `rds.publicly-accessible` | high | region | RDS instances with a public endpoint |
| `rds.storage-unencrypted` | high | region | RDS instances without storage encryption |
| `lambda.deprecated-runtime` | medium | region | functions on runtimes AWS no longer patches (python3.8, nodejs16.x, go1.x, ...) |
| `lambda.public-url` | high | region | function or alias URLs with `AuthType NONE` (anyone can invoke) |
| `lambda.sqs-trigger-no-max-concurrency` | medium | region | Enabled SQS triggers with no maximum concurrency: a backlog can scale the function up until whatever it calls downstream is overwhelmed |
| `cloudfront.origin-not-https` | medium | global | distributions whose custom origins use `http-only` or `match-viewer` (unencrypted CloudFront-to-origin traffic) |
| `cloudfront.viewer-http-allowed` | medium | global | distributions with a cache behavior (default or path) set to `allow-all`, so visitors can get pages over plain HTTP instead of a redirect |
| `cloudfront.logging-disabled` | low | global | distributions with standard access logging off, so there is no record of requests, status codes or bots when something goes wrong |
| `cloudfront.lambda-edge-short-timeout` | low | global | origin-request/origin-response Lambda@Edge functions still on the 3 second default timeout (they may run up to 30), which surfaces as 502/503 for visitors |
| `cloudwatch.alarm-no-actions` | medium | region | Alarms with no alarm action (or actions switched off), so nobody is told when they fire |
| `cloudwatch.alarm-no-data` | low | region | Alarms in INSUFFICIENT_DATA for over 24 hours, usually a wrong metric or a replaced resource, so they can never fire |
| `elbv2.no-targets` | low | region | Load balancers whose target groups have no registered targets (or that have no listeners at all): billed hourly while serving nobody; redirect-only balancers are skipped |
| `elbv2.http-not-redirected` | medium | region | ALB HTTP listeners that serve traffic instead of redirecting to HTTPS |
| `elbv2.access-logs-disabled` | medium | region | Application Load Balancers with access logging off, so requests and real client addresses are not recorded (network balancers are skipped) |
| `kms.rotation-disabled` | medium | region | customer-managed symmetric KMS keys without automatic rotation |
| `apprunner.single-instance` | medium | region | RUNNING App Runner services whose scaling configuration keeps a minimum of one instance (the default), so one instance failure is an outage until the replacement is up |
| `autoscaling.scaling-suspended` | medium | region | Auto Scaling groups or ECS/DynamoDB/RDS scaling targets left with scale-in (or scale-out) paused, e.g. after a sale |
| `autoscaling.launch-template-imdsv1` | high | region | Auto Scaling groups whose launch template still allows IMDSv1, so every new instance comes back without IMDSv2 |
| `autoscaling.warm-pool-running` | low | region | Auto Scaling groups whose warm pool is in the Running state, so its spare instances are billed like running servers while serving no traffic (a Stopped pool costs only the disks); delete or stop the pool after the peak |
| `autoscaling.at-max-capacity` | medium | region | EC2 Auto Scaling groups and ECS services that scale between a minimum and a maximum but already run at the maximum, so more load adds nothing (fixed-size targets skipped; a hit during a real peak is expected) |
| `sns.subscription-pending` | medium | region | SNS subscriptions never confirmed; **high** when nobody on the topic is confirmed (alarms reach no one) |
| `sqs.no-dead-letter-queue` | medium | region | queues with no redrive policy (poison messages retried until they expire); **high** when the configured DLQ was deleted |
| `sqs.dlq-has-messages` | high | region | Dead-letter queues that hold messages: work that failed repeatedly and that nothing will retry |
| `sqs.queue-no-backlog-alarm` | low | region | Queues (other than dead-letter queues) that no CloudWatch alarm watches, so a consumer that keeps failing lets the backlog grow for days with nobody told. Medium when an enabled Lambda trigger reads the queue, since the function then retries the same messages at high concurrency |
| `ecr.no-lifecycle-policy` | low | region | Repositories with more than 20 images and no lifecycle policy: a pipeline that pushes an image on every deploy fills the repository for ever, and storage is billed per GB-month (any policy passes; its rules are not judged) |
| `ecs.agent-disconnected` | high | region | ACTIVE ECS container instances whose agent lost contact: no tasks can be placed or stopped there |
| `ecs.no-circuit-breaker` | medium | region | Rolling-update ECS services without the deployment circuit breaker (or without rollback), so a broken deploy retries forever |
| `ecs.single-task-service` | medium | region | Replica ECS services with a desired count of 1, so one task or host failure is an outage (scaled-to-0 and DAEMON services skipped) |
| `ecs.task-no-cpu-reservation` | low | region | Services whose EC2 tasks reserve no CPU (no task-level or container `cpu`), so hosts are packed by memory only and tasks starve each other at peak (Fargate-only task definitions skipped) |
| `ecs.task-secret-ref-malformed` | high | region | ECS task definitions whose secret or log-option `valueFrom` cannot resolve (empty, padded with whitespace, two ARNs in one value, wrong service, incomplete or over-long ARN), so tasks stop with TaskFailedToStart; also scans each family's latest revision (medium when no service uses it yet), because a circuit-breaker rollback hides a broken one |
| `logs.no-retention` | low | region | CloudWatch log groups that never expire (shows GiB stored) |
| `iam.root-mfa` | critical | global | root user without MFA |
| `iam.access-key-old` | medium | global | active access keys older than 90 days |
| `iam.access-key-unused` | medium | global | active access keys unused for 90 days (or never used) |
| `iam.user-no-mfa` | high | global | users with a console password but no MFA device |
| `iam.user-inactive` | medium | global | users who can still sign in (password or active key) but have not for 90 days: leftover access after someone leaves |
| `iam.user-admin-access` | high | global | users with AdministratorAccess / IAMFullAccess (direct, via group or inline `*`); **critical** if the user also has an active access key |
| `iam.readonly-group-has-write` | high | global | groups named read-only / view / audit that also carry a FullAccess or ReadWrite policy (or inline write actions): the name says one thing, the access says another |
| `iam.user-direct-policy` | low | global | Users with managed or inline policies attached directly instead of through a group, so access follows the person and hides from group reviews |
| `ce.anomaly-detection-silent` | low | global | Accounts with no Cost Anomaly Detection monitor, or a monitor that no alert subscription with a subscriber reads: a sudden cost spike is then seen only on the invoice (from a member account a monitor in the management account may not be visible) |
| `budgets.none-configured` | medium | global | accounts with no AWS Budget at all, so a runaway service is first seen on the monthly invoice |
| `savingsplans.low-utilization` | medium | global | Savings Plans that used less than 90% of their commitment over the last 30 days: the hourly commitment is billed anyway and cannot be cancelled, so the unused part is money lost until the plan ends |

Run `aws-audit list-checks` for the current list.

## Install

```bash
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

Requires Python 3.10+.

## Usage

```bash
# one region, using a named profile
aws-audit scan --profile audit --region eu-west-1

# several regions, or every enabled region
aws-audit scan --region eu-west-1 --region us-east-1
aws-audit scan --all-regions

# only some checks (exact id or service prefix)
aws-audit scan --region eu-west-1 --check ec2
aws-audit scan --region eu-west-1 --check s3.public-access

# everything except some checks, and only show medium or worse
aws-audit scan --region eu-west-1 --skip-check logs --skip-check ec2.unattached-eip
aws-audit scan --region eu-west-1 --min-severity medium

# JSON for other tools
aws-audit scan --region eu-west-1 --format json > findings.json

# Markdown, e.g. for a GitHub Actions job summary or a PR comment
aws-audit scan --all-regions --format markdown >> "$GITHUB_STEP_SUMMARY"

# SARIF 2.1.0, for GitHub code scanning
aws-audit scan --all-regions --format sarif --fail-on none > aws-audit.sarif

# several accounts in one report (one --profile per account)
aws-audit scan --profile dev --profile staging --profile prod --all-regions
```

### Scanning several accounts

Repeat `--profile` to audit several accounts in one run. Each profile is scanned with its
own default region (or the `--region` / `--all-regions` you pass) and every finding is
labelled with the account id, so the report shows which account a problem is in:

```text
SEVERITY  CHECK                  ACCOUNT       REGION      RESOURCE     MESSAGE
critical  iam.user-admin-access  222222222222  global      ci-deployer  active access key with admin/IAM-write access ...
high      iam.user-no-mfa        111111111111  global      alice        console password set but no MFA device ...
```

- A profile that cannot authenticate shows up as a `credentials` error for that profile;
  the other accounts are still scanned.
- `--fail-on` looks at findings from every account.
- In SARIF the account is part of the alert path and fingerprint, so the same issue in two
  accounts is two alerts. With a single profile the output is unchanged.

Markdown output sorts findings worst first. For a ready-made daily scan using GitHub OIDC and a
read-only role, see [`examples/github-actions-scheduled-scan.yml`](examples/github-actions-scheduled-scan.yml).

SARIF output puts each finding in the repo's Security tab as a code scanning alert. Every result
has a fingerprint of check + region + resource, so a weekly scan keeps one alert per problem and
closes it once the resource is fixed. See
[`examples/github-actions-code-scanning.yml`](examples/github-actions-code-scanning.yml).

Example output (a test account with one old instance and one new bucket):

```text
SEVERITY  CHECK                       REGION     RESOURCE                        MESSAGE
--------  --------------------------  ---------  ------------------------------  ----------------------------------------------
high      ec2.ebs-unencrypted-volume  eu-west-1  vol-905b6845916b78815           8 GiB gp2 volume is not encrypted (attached to i-f28e562186df903dd)
high      ec2.imdsv2-not-required     eu-west-1  i-f28e562186df903dd (bastion)   IMDSv1 is still allowed (HttpTokens is not 'required'); ...
high      s3.public-access            global     static-site-assets              Block Public Access is incomplete (off: BlockPublicAcls, ...)
medium    ec2.ebs-default-encryption  eu-west-1  ebs-defaults/eu-west-1          EBS encryption by default is off, ...
medium    s3.public-access            global     account/s3-block-public-access  account-level Block Public Access is not fully on (off: ...)

5 finding(s): 3 high, 2 medium; 0 error(s)
```

A check that cannot run (for example `AccessDenied`) is listed under "Checks that could not run"
instead of stopping the scan.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on` (default `high`) |
| 1 | at least one finding at or above `--fail-on` |
| 2 | bad arguments, no region, or credentials/API failure before the scan |

Use `--fail-on critical` to only fail on the worst findings, or `--fail-on none` to always exit 0.
`--min-severity` only filters what is printed; `--fail-on` always looks at every finding.

## Permissions

The AWS managed policy `SecurityAudit` covers every check except four that need an extra permission:
`budgets.none-configured` needs `budgets:ViewBudget`, `savingsplans.low-utilization` needs
`ce:GetSavingsPlansUtilizationDetails` (the managed policy has neither, and Cost Explorer charges
about $0.01 for each call, one per scan), `ce.anomaly-detection-silent` needs
`ce:GetAnomalyMonitors` and `ce:GetAnomalySubscriptions`, and `s3.public-acl-risk` needs
`s3:GetBucketOwnershipControls`. The exact calls are:
`ec2:DescribeRegions`, `ec2:DescribeVolumes`, `ec2:DescribeInstances`, `ec2:DescribeImages`,
`ec2:GetEbsEncryptionByDefault`, `sts:GetCallerIdentity`, `s3:ListAllMyBuckets`,
`s3:GetAccountPublicAccessBlock`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketOwnershipControls`,
`ec2:DescribeAddresses`, `ec2:DescribeSecurityGroups`, `ec2:DescribeNatGateways`, `ec2:DescribeRouteTables`,
`cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`,
`config:DescribeConfigurationRecorderStatus`, `rds:DescribeDBInstances`, `iam:GetAccountSummary`, `iam:ListUsers`,
`iam:ListAccessKeys`, `iam:GetAccessKeyLastUsed`, `lambda:ListFunctions`, `lambda:GetFunctionConfiguration`, `lambda:ListAliases`, `lambda:GetFunctionUrlConfig`,
`lambda:ListEventSourceMappings`,
`elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeListeners`, `elasticloadbalancing:DescribeLoadBalancerAttributes`, `logs:DescribeLogGroups`,
`ec2:DescribeSnapshots`, `ec2:DescribeSnapshotAttribute`, `kms:ListKeys`, `kms:DescribeKey`, `kms:GetKeyRotationStatus`, `iam:GetLoginProfile`,
`iam:ListMFADevices`, `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy`,
`iam:ListGroupsForUser`, `iam:ListAttachedGroupPolicies`, `iam:ListGroupPolicies`, `iam:GetGroupPolicy`,
`iam:ListGroups`, `iam:GetGroup`, `budgets:DescribeBudgets` (action `budgets:ViewBudget`),
`autoscaling:DescribeAutoScalingGroups`, `application-autoscaling:DescribeScalableTargets`,
`sns:ListSubscriptions`, `cloudfront:ListDistributions`, `cloudfront:GetDistributionConfig`,
`ecs:ListClusters`, `ecs:ListServices`, `ecs:DescribeServices`, `ecs:ListContainerInstances`,
`ecs:DescribeContainerInstances`, `ecs:DescribeTaskDefinition`, `ecs:ListTaskDefinitions`,
`apprunner:ListServices`, `apprunner:DescribeService`, `apprunner:DescribeAutoScalingConfiguration`,
`sqs:ListQueues`, `sqs:GetQueueAttributes`, `cloudwatch:DescribeAlarms`,
`ecr:DescribeRepositories`, `ecr:GetLifecyclePolicy`, `ecr:DescribeImages`,
`ce:GetSavingsPlansUtilizationDetails`, `ce:GetAnomalyMonitors`, `ce:GetAnomalySubscriptions`.

## Development

```bash
pytest                      # tests run against moto, never a real account
ruff check . && ruff format --check .
```

Adding a check: write a generator in `src/aws_audit/checks/<service>.py`, decorate it with
`@check("<service>.<name>", "<title>", Severity.X)`, yield `Issue(resource, message)` for each
problem, import the module in `checks/__init__.py`, and add a moto test.

## License

MIT
