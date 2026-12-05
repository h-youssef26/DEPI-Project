# Permissions — every part (updated)

Nothing was added to your IAM policy and no IAM identity/key/rule was created. `cci-collector` is used for reads, plus the SQS
receive/delete that Part 1 already performs. Credentials are never read from code or `.env`: boto3 uses your AWS profiles.

| Part / component | AWS identity | AWS APIs / services | Read / write | Local files / DB | API auth | Depends on |
|---|---|---|---|---|---|---|
| 1 Collector (unchanged) | `cci-collector` (`AWS_PROFILE`, eu-north-1) | `sts:GetCallerIdentity`; `ec2:Describe{Instances,SecurityGroups,Vpcs,Subnets,RouteTables,NetworkInterfaces}`; `iam:ListRoles, ListPolicies(Local), GetPolicyVersion, ListAttachedRolePolicies`; `s3:ListAllMyBuckets`; `sqs:ReceiveMessage, DeleteMessage` (its own loop) | read-only (+ SQS delete) | `AWS-CONF/data/snapshots/*.json`, `AWS-CONF/data/events.db` | none | — |
| 2 Detection (normalizer, `from_event`) | none | none | — | none | none | raw events |
| 3 Graph | none | none | — | none | none | adapted snapshot |
| 4 Intelligence (assessment, incidents) | none | none | — | none | none | Parts 2, 3 |
| 5 Backend: snapshot collection / scan / auto-scan | `cci-collector` | Part 1 calls + enrichment `iam:GetInstanceProfile, ListRolePolicies, GetRolePolicy, GetPolicy, GetPolicyVersion`, `s3:GetBucketTagging, GetBucketPublicAccessBlock, GetBucketPolicy, GetBucketPolicyStatus, GetBucketAcl` | read-only | `integrated/data/cci.db` | JWT | Part 1 module imported unmodified |
| 5 Backend: SQS consumer (`SQS_CONSUMER=true`, `/ingest/sqs`) | `cci-collector` | `sqs:ReceiveMessage`, `sqs:DeleteMessage` on the queue (same as Part 1 already needs); optional `sqs:GetQueueAttributes` for diagnostics | queue read + delete of **processed** messages | same DB | JWT for the API | queue + EventBridge rules (not created by me) |
| 5 Backend: remediation (approved fixes only) | **separate** `cci-remediator` (not created) | `ec2:Revoke/AuthorizeSecurityGroupIngress`; `iam:Get/Delete/Put/Attach/DetachRolePolicy`; `s3:*BucketPublicAccessBlock`, `s3:Get/Put/DeleteBucketPolicy`, `s3:Get/PutBucketAcl` | **write** | audit rows in DB | login + `{"confirm":true}`; default `REMEDIATION_MODE=dry_run` | allow-lists |
| Frontend | none | none (talks only to the backend API) | — | browser `sessionStorage` token | JWT | backend |

## Missing / unverified
* Your IAM policy for `cci-collector` could not be read. `SecurityAudit`/`ReadOnlyAccess` cover every read above; a custom policy may not.
  Missing calls show up in each snapshot's `data_gaps` and in the dashboard's Resource Inventory banner. `scripts\01_check_access.ps1` lists them.
* `scripts\07_verify_sqs_readonly.ps1` needs `sqs:GetQueueAttributes`, `events:ListRules` (probably not in your policy; denial just tells you so).
* To receive the full event set you must update EventBridge rules (new AWS resources/changes: **requires your approval**, see `EVENTBRIDGE.md`).
* Live remediation still needs the separate write identity (`iam/remediator-policy.TEMPLATE.json`), **not created**.

## Windows
Your venv, `pip install -r integrated\requirements.txt`, `integrated\.env`, AWS profiles in `%USERPROFILE%\.aws\config`. The API listens on 127.0.0.1 only; the dashboard is served by the same process at http://127.0.0.1:8000/.
