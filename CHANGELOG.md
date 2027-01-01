# Changelog

## Unreleased

### Added
- `ce.anomaly-detection-silent` (low, global): accounts where Cost Anomaly Detection cannot warn
  anyone. Either no monitor exists, or a monitor exists but no alert subscription with a
  subscriber reads it, so the anomalies it finds go nowhere. Both look fine in the console until
  the invoice arrives. A monitor in an organization's management account can cover a member
  account without being visible from it, so the no-monitor finding says to check there first.
  Needs `ce:GetAnomalyMonitors` and `ce:GetAnomalySubscriptions`, which the `SecurityAudit`
  policy does not include.
- `ecr.no-lifecycle-policy` (low, region): ECR repositories that hold more than 20 images and have
  no lifecycle policy. A pipeline that pushes an image on every deploy fills a repository for ever,
  and storage is billed per GB-month, so old builds nobody will roll back to keep costing money.
  The message gives the image count and the sum of the image sizes; layers shared between images
  are stored once, so the bill is lower than that sum. Any lifecycle policy passes; whether its rules
  actually expire anything is not judged. It uses only calls the `SecurityAudit` policy already
  has.
- `ec2.instance-no-iam-profile` (low, region): running instances with no instance profile. Without
  a role SSM Session Manager cannot reach a server, so people log in over SSH, and anything on it
  that calls AWS needs access keys stored on its disk. Systems Manager can also manage an instance
  without a role when Default Host Management Configuration is on; the check does not look at
  that setting, and its message says so. Instances in an Auto Scaling group are reported once per
  group, since the fix is a single change in the launch template. It uses only calls the
  `SecurityAudit` policy already has.
- `ec2.eip-on-stopped-instance` (low, region): Elastic IPs still attached to an instance that has
  been stopped for 7 days or more. An address AWS assigned on its own is released at stop, but an
  Elastic IP stays and is billed every hour. Servers stopped each night or weekend are not
  flagged, and neither are Auto Scaling instances. It uses only calls the `SecurityAudit` policy
  already has.
- `s3.public-acl-risk` (high, global): buckets that still have ACLs enabled (object ownership
  `ObjectWriter` or `BucketOwnerPreferred`, or none set) and do not ignore public ACLs. An object
  uploaded with a public-read ACL is then readable by anyone, whatever the bucket policy says.
  High when Block Public Access does not reject new public ACLs, medium when it does but
  `IgnorePublicAcls` is off, so ACLs that already exist are still served. Buckets with
  `BucketOwnerEnforced` or `IgnorePublicAcls` on (bucket or account) are skipped. Needs
  `s3:GetBucketOwnershipControls`, which the `SecurityAudit` policy does not include.

## 0.8.0 - 2026-12-28

Sixteen checks: access that is handed out one user at a time, services with no spare
capacity or a single instance, task definitions ECS cannot start, load balancers and
security groups nobody uses, and cost leaks such as an underused Savings Plan or an idle
NAT gateway. 56 checks in total.

### Added
- `iam.user-direct-policy` (low, global): users with managed or inline policies attached directly
  instead of through a group. Access then follows the person, hides from group reviews and is
  easy to forget when someone changes teams or leaves. In an account whose groups are empty it
  is the sign that access is not managed through them at all.
- `apprunner.single-instance` (medium): RUNNING App Runner services whose scaling configuration
  keeps a minimum of one instance, which is the default. If that instance fails (an AWS-side stop,
  a crash) the service has nothing to answer requests until the replacement is up. Paused services
  and ones being created or deleted are skipped. New service module; the `SecurityAudit` policy
  already includes the three calls it needs.
- `autoscaling.at-max-capacity` (medium): EC2 Auto Scaling groups and ECS services that scale
  between a minimum and a maximum but already run at the maximum, so a rise in load adds nothing.
  Fixed-size targets (minimum equal to maximum) are skipped. It is a point-in-time reading: a hit
  during a real peak is expected, a hit on a quiet day means the ceiling is too low.
- `autoscaling.warm-pool-running` (low): Auto Scaling groups whose warm pool is in the Running
  state. A Running pool keeps its spare instances powered on, so each one is billed like a
  server while it serves no traffic; a Stopped pool keeps the same instances ready for the cost
  of their disks. Running is the right choice for a planned peak because instances join fastest,
  so the finding is the reminder to delete the pool or switch it to Stopped once the peak is
  over. Pools being deleted are skipped. Read from the group description, so no extra call and
  no new permission.
- `ecs.task-secret-ref-malformed` (high, or medium when no service runs the revision): task
  definitions whose secret or log-option `valueFrom` ECS cannot resolve, so tasks stop with
  `TaskFailedToStart`. Reported: an empty value, whitespace or a line break around it, two ARNs
  pasted into one value, an ARN for a service other than Secrets Manager or SSM, an incomplete
  ARN, and a Secrets Manager ARN with more than `key:stage:version` after the name. Valid forms
  (names, partial ARNs, `:KEY::`, SSM, other partitions) are left alone. Revisions that services
  run are scanned, and so is the latest revision of every family: a deployment circuit breaker
  rolls the service back and hides the broken revision until the next deploy. Whether the secret
  exists, or holds the JSON key, is not checked, because that needs reading secret values.
- `iam.readonly-group-has-write` (high, global): groups whose name says read-only, view or audit
  but that also hold a FullAccess / ReadWrite managed policy or an inline policy with write
  actions. Self-service statements scoped to `${aws:username}` (a user managing their own keys) are
  ignored. Everyone in the group can change resources while the name promises they cannot.
- `budgets.none-configured` (medium, global): accounts with no AWS Budget. Needs
  `budgets:ViewBudget`, which the `SecurityAudit` managed policy does not include. A budget in an
  organization's management account can cover a member account without being visible from it.
- `lambda.sqs-trigger-no-max-concurrency` (medium): enabled SQS triggers with no maximum
  concurrency. Lambda adds pollers as a queue backs up, so a backlog (a retry storm, a trigger
  that was switched back on) can run the function hundreds of times at once and hit whatever it
  calls downstream. Disabled triggers and non-SQS sources are skipped.
- `ecs.task-no-cpu-reservation` (low): services whose EC2 tasks reserve no CPU, neither at task
  level nor on any container. Hosts are then packed by memory alone and tasks starve each other
  when traffic peaks. Fargate-only task definitions are skipped (Fargate requires a CPU size).
- `elbv2.no-targets` (low): load balancers whose target groups have no registered target, or that
  have no listeners and no target groups. Typical leftover of a migration, with the old scaling
  group at 0/0/0. A balancer with only redirect or fixed-response listeners is left alone.
- `ec2.security-group-unused` (low): security groups that no network interface, launch template
  version, launch configuration, ECS service or other group's rule uses (a rule pointing a group at
  itself does not count). Scaled-to-zero services and pinned template versions still count as use.
  A group kept alive only by another unused group shows up on the next run, after the first is
  deleted. `default` groups are skipped. Not seen: a VPC Lambda that went Inactive.
- `elbv2.access-logs-disabled` (medium): Application Load Balancers with access logging off.
  The balancer is often the only place real client addresses are visible, since a web server
  behind it usually logs the balancer's own private address. With logging off, "who still calls
  this service?" has no answer, and enabling it later only helps from that day on. Network
  balancers are skipped (their logs cover TLS connections only). The `SecurityAudit` policy
  already includes the call it needs.
- `ec2.instance-old-ami` (low): running instances whose base image (AMI) is more than two years
  old, or can no longer be found. An old image usually means an operating system that has gone
  out of support and a server nobody has rebuilt in years. It can still be healthy if it is
  patched in place, so this is a prompt to check, not proof. One line per image, listing the
  instances on it. An image that no longer exists, or is no longer shared with the account, is
  reported too: its age is unknown and an identical replacement cannot be launched from it.
  Stopped instances are skipped. The `SecurityAudit` policy already includes the two calls it needs.
- `savingsplans.low-utilization` (medium, global): active Savings Plans that used less than 90% of
  their commitment over the last 30 days. The commitment is billed every hour whether or not
  anything uses it, and a plan cannot be cancelled, so the message gives the unused amount, the
  monthly rate and what is still to come until the plan ends. A typical cause is servers moved to
  another instance family while the plan still covers the old one. Reads one Cost Explorer
  response per 30-day window (about $0.01) and needs `ce:GetSavingsPlansUtilizationDetails`, which
  `SecurityAudit` does not include. In an organization run it against the paying account: a
  member account may see no plan data and then reports nothing. New module.
- `ec2.nat-gateway-unused` (low): available NAT gateways that no route table sends traffic to, or
  that are referenced only by route tables attached to nothing (no subnet, no gateway, not the
  main table), the leftover of a cleanup that removed the subnets but not the gateway. A gateway
  bills per hour and per GB processed even when idle, and deleting it does not release its
  Elastic IP, so the message names the address. Use is judged by routes, not traffic: a gateway
  serving a rarely-run job can look idle in the metrics and still be needed. Not seen: a route
  table attached to a subnet with nothing in it counts as use. Gateways under a day old are
  skipped. The `SecurityAudit` policy already covers the two calls it needs (`ec2:Describe*`).
- `sqs.queue-no-backlog-alarm` (low, medium when an enabled Lambda trigger reads the queue): queues
  that no CloudWatch alarm watches. When a consumer keeps failing, every message returns to the
  queue and the backlog grows quietly, as in a retry storm that ran for days before anyone
  noticed. Any alarm on one of the queue's own metrics counts, including metric-math alarms, and
  its threshold and actions are not judged (`cloudwatch.alarm-no-actions` covers actions).
  Dead-letter queues are skipped, `sqs.dlq-has-messages` covers them. Not seen: SEARCH-expression
  alarms, alarms kept in another account and monitoring outside CloudWatch. The `SecurityAudit`
  policy already covers the calls it needs.

## 0.7.0 - 2026-12-11

Thirteen checks taken from real operations work: alarms that notify nobody, dead-letter queues
holding failed work, CloudFront settings that hide problems, unused credentials and forgotten
servers. 40 checks in total.

### Added
- `cloudfront.lambda-edge-short-timeout` (low, global): origin-request and origin-response
  Lambda@Edge functions still on the 3 second default timeout. These events may run for up to
  30 seconds; a function that waits on a slow origin shows up to visitors as a 502 or 503.
  Viewer-side functions are skipped because AWS caps them at 5 seconds.
- `cloudfront.logging-disabled` (low, global): distributions with standard access logging off.
  Without logs an incident or a bot-traffic spike cannot be investigated afterwards.
- `secretsmanager.secret-unused` (low): secrets not read for 90 days, or never read since they
  were created. A leftover credential nobody owns is never rotated or reviewed. Secrets
  scheduled for deletion are skipped.
- `ec2.instance-stopped-long` (low): instances stopped for more than 30 days. Compute stops
  billing but the EBS volumes do not, and the server is no longer patched. Instances in an Auto
  Scaling group (warm pools) are skipped.
- `sqs.dlq-has-messages` (high): dead-letter queues that hold messages. Each one is an order,
  email or event the consumer gave up on; nothing retries it and it is lost when retention ends.
- `cloudwatch.alarm-no-actions` (medium): metric alarms with no alarm action, or with actions
  disabled, so the alarm changes colour but nobody is notified.
- `cloudwatch.alarm-no-data` (low): alarms stuck in INSUFFICIENT_DATA for more than 24 hours.
  Usually the metric name is wrong or the resource it watched was replaced, so the alarm
  looks healthy but can never fire.
- `sqs.no-dead-letter-queue` (medium, high when the DLQ no longer exists): queues with no
  redrive policy, so a message the consumer can never process is retried after every
  visibility timeout and hits the downstream system each time. Queues that are another
  queue's DLQ are skipped.
- `ecs.agent-disconnected` (high): ACTIVE container instances whose ECS agent is not
  connected. ECS cannot place or stop tasks on them, and a rolling deploy can wait on them.
- `autoscaling.launch-template-imdsv1` (high): ASGs (including mixed instances policies)
  whose launch template version allows IMDSv1. Fixing running instances does not stick
  when the next scale-out launches from the same template.
- `ecs.no-circuit-breaker` (medium): ECS-controller services with the deployment circuit
  breaker off, or on without rollback. CodeDeploy/external services are skipped.
- `cloudfront.viewer-http-allowed` (medium, global): distributions where the default or
  any path behavior uses `allow-all`, so an http:// visit is served unencrypted instead of
  redirected. Checked per behavior, because a path added later can differ from the default.
- `ecs.single-task-service` (medium): ACTIVE replica services with a desired count of 1.
  A host retirement or task crash takes the service down until a replacement is healthy.

## 0.6.0 - 2026-12-03

Four checks found in real operations work: scaling left paused after a traffic peak, a
shared SSH key pair, alert subscriptions nobody confirmed, and CloudFront origins reached over
plain HTTP. 27 checks in total.

### Added
- `autoscaling.scaling-suspended` (medium): Auto Scaling groups with scaling processes
  suspended, and Application Auto Scaling targets (ECS services, DynamoDB tables, RDS,
  ...) with scale-in, scale-out or scheduled scaling suspended. Catches scale-in that was
  paused for a traffic peak and never resumed.
- `ec2.shared-key-pair` (medium): a key pair launched on 3 or more live instances, which
  works like a shared password and has to be rotated everywhere when someone leaves.
- `sns.subscription-pending` (medium, high when a topic has no confirmed subscriber): email/SMS
  subscriptions still in PendingConfirmation, so alarm notifications reach nobody. Endpoints are
  never printed.
- `cloudfront.origin-not-https` (medium, global): custom origins reached over plain HTTP
  (`http-only` or `match-viewer`), even though visitors see HTTPS.

## 0.5.0 - 2026-11-30

### Added
- `iam.user-no-mfa` (high): console users without an MFA device.
- `iam.user-inactive` (medium): users who can still sign in but have not for 90 days,
  the usual leftover access when someone leaves.
- `iam.user-admin-access` (high): users holding AdministratorAccess or IAMFullAccess
  directly, through a group or an inline `*` policy; critical when the user also has an
  active access key, since a leaked key could create new admins.
- Repeatable `--profile` to scan several accounts in one run. Findings and errors carry the
  account id; table, Markdown and SARIF show it, JSON adds an `account` field.
- A profile that cannot authenticate is reported as a `credentials` error instead of
  stopping the scan of the other accounts.

## 0.4.0 - 2026-11-25

### Added
- `--format sarif` (SARIF 2.1.0) for GitHub code scanning, with stable per-resource fingerprints.
- `examples/github-actions-code-scanning.yml`: weekly scan uploaded with `upload-sarif`.
- `ec2.snapshot-public` (critical): EBS snapshots shared with all AWS accounts.
- `kms.rotation-disabled`: customer-managed symmetric keys without automatic rotation.

### Changed
- Minimum versions are back to what the code needs: `boto3>=1.34`, `setuptools>=77`
  (a Dependabot update had raised them to the newest releases).
- Dependabot keeps those minimums unless a new release requires a change.
- CI actions updated (`actions/checkout` v7, `actions/setup-python` v7).

## 0.3.0 - 2026-11-23

### Added
- `ec2.sg-admin-port-open`: admin and database ports open to the internet.
- `rds.publicly-accessible`, `rds.storage-unencrypted`.
- `lambda.deprecated-runtime`, `lambda.public-url` (function and alias URLs).
- `--format markdown`: worst-first table for job summaries and PR comments.
- `examples/github-actions-scheduled-scan.yml`: daily scan over OIDC with a read-only role.
- `elbv2.http-not-redirected` (default action only) and `logs.no-retention`.
- `--skip-check ID` to leave checks out (exact id or service prefix).
- `--min-severity` to hide lower findings from the report; `--fail-on` still sees all of them.
- Dependabot (weekly, grouped) for pip and GitHub Actions.

## 0.2.0

### Added
- Logging: `cloudtrail.region-not-logged`, `config.recorder-off`.
- Unused resources: `ec2.unattached-eip`, `ec2.unattached-volume`.
- IAM: `iam.root-mfa`, `iam.access-key-old`, `iam.access-key-unused`.

## 0.1.0

### Added
- Scanner core: check registry (regional and global scope, service-prefix selection), runner that records API errors per check, table and JSON output, `--fail-on` exit codes.
- EC2: `ec2.ebs-default-encryption`, `ec2.ebs-unencrypted-volume`, `ec2.imdsv2-not-required`.
- S3: `s3.public-access`.
- CI: ruff, pytest on Python 3.10 to 3.13, CLI smoke test.
