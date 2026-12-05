# Run from: cci-platform\integrated.  READ-ONLY checks of the existing SQS/EventBridge wiring (nothing is created or changed).
# Needs: SQS_QUEUE_URL in .env; AWS CLI v2. events:ListRules/ListTargetsByRule and sqs:GetQueueAttributes may not be in your
# cci-collector policy: a DENIED line then just tells you which permission is missing (see docs\EVENTBRIDGE.md).
$ErrorActionPreference = "Continue"
$url = (Select-String -Path .env -Pattern "^SQS_QUEUE_URL=(.+)$").Matches.Groups[1].Value
if (-not $url) { Write-Host "Set SQS_QUEUE_URL in .env first"; exit 1 }
Write-Host "--- queue attributes (messages waiting, redrive policy = DLQ)"
aws sqs get-queue-attributes --queue-url $url --attribute-names All --profile cci-collector --region eu-north-1
Write-Host "--- EventBridge rules in eu-north-1 (EC2 / S3)"
aws events list-rules --profile cci-collector --region eu-north-1
Write-Host "--- EventBridge rules in us-east-1 (IAM events are only delivered there)"
aws events list-rules --profile cci-collector --region us-east-1
Write-Host "Compare each rule's eventName list with infra\eventbridge-rules.TEMPLATE.json (docs\EVENTBRIDGE.md)."
