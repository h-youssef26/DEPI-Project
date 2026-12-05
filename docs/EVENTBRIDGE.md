# SQS / EventBridge: verification and required rule changes

## What I could and could not verify
* **Verified (code/infra files):** the team Terraform rule (`originals_backup/csci-platform/infra/lab/events.tf`) delivers only about 30
  API names. Part 1's own consumer (`aws_collector.py`) reads `cci-events-queue` but (a) never stores events that carry an `errorCode`
  (it deletes them), (b) skips and re-queues messages without a top-level `event_id` (raw EventBridge events have `id`/`detail.eventID`),
  (c) stores only the raw body; it has no DLQ handling.
* **NOT verified:** what rules/targets/DLQ exist in *your* AWS account. I had no AWS access. Run `scripts\07_verify_sqs_readonly.ps1`
  (read-only) and compare. The platform consumer is tested against fake SQS clients only.

## Use exactly one consumer
Part 1's `main()` and the platform's consumer read the same queue and would split the messages. Use the platform consumer
(`SQS_CONSUMER=true`) for the dashboard. Because it records every event (even failed/ignored) in `event_log`, nothing disappears.

## Proposed rules (NOT applied: creating/changing EventBridge rules changes your AWS account, needs your explicit approval)
`infra/eventbridge-rules.TEMPLATE.json` lists 72 APIs:
* Rule A in **eu-north-1**: EC2/VPC/subnet/route/ENI/S3 events -> the queue.
* Rule B in **us-east-1**: IAM events (IAM is global; CloudTrail delivers them in us-east-1 only). **Open item I could not verify offline:**
  whether a us-east-1 rule can target an SQS queue in eu-north-1 directly. If your console does not allow it, the usual route is a
  us-east-1 rule that forwards to the eu-north-1 *event bus*, plus a second rule on that bus targeting the queue. Part 1's original
  proposal also notes this region split. Until that is in place, IAM changes are still detected by the snapshot diff.
* The queue's resource policy must allow `events.amazonaws.com` to `sqs:SendMessage` from the rule(s).
* Dead-letter queue: set a redrive policy on `cci-events-queue` (e.g. `maxReceiveCount=5`); messages the consumer cannot process stay
  on the queue (never deleted) and move to the DLQ automatically. `processing_failures` shows attempts.
A test (`test_eventbridge_rule_template_matches_what_the_code_understands`) guarantees every API name in the template is understood by the code.
