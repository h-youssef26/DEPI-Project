# Real-AWS test plan (nothing here has been run; every step that changes AWS needs your approval)

## A. Read-only (safe)
1. `.\scripts\01_check_access.ps1` → all OK.  2. Start backend, run `.\scripts\04_api_smoke_real.ps1`.
Expect: your real account (774888247758): 1 EC2, 2 SGs, `paths: []`, scan with no changes — your account has no sensitive bucket, instance role or public IP yet, so no attack path can exist.

## B. Real change detection + fix (CHANGES AWS: free, reversible, one throw-away security group)
Use an admin profile of yours (`<ADMIN>`), never `cci-collector`. The VPC id is from your real snapshot.
1. Create: `aws ec2 create-security-group --group-name cci-test-sg --description cci-test --vpc-id vpc-05aafd1033e98192b --profile <ADMIN> --region eu-north-1` → note `sg-XXXX`. (Attached to nothing. Cost: none. Revert: step 7.)
2. Baseline: `POST /snapshots/collect`.
3. Change: `aws ec2 authorize-security-group-ingress --group-id sg-XXXX --protocol tcp --port 22 --cidr 0.0.0.0/0 --profile <ADMIN> --region eu-north-1`
4. Detect: `POST /scan` → incident `SG_ADMIN_PORT_OPEN` (no path, score about 10). `GET /incidents/{id}/fix-preview` lists exact change, permission, cost, verification, revert.
5. Dry run: `POST /incidents/{id}/approve-fix {"confirm":true}` with `REMEDIATION_MODE=dry_run` → recorded, nothing changes.
6. Live (needs your approval + a `cci-remediator` profile from `iam/remediator-policy.TEMPLATE.json` with the SG id filled in): `.env`: `REMEDIATION_MODE=boto3`, `ALLOWED_SECURITY_GROUPS=sg-XXXX`, restart, approve again → `verified`. Check: `aws ec2 describe-security-groups --group-ids sg-XXXX`. Undo: `POST /remediations/{id}/rollback`.
7. Cleanup: `aws ec2 delete-security-group --group-id sg-XXXX --profile <ADMIN>`.
S2/S3 on real AWS need an IAM role and an S3 bucket (free, but they modify your account): same pattern with `ALLOWED_ROLES` / `ALLOWED_BUCKETS`.
