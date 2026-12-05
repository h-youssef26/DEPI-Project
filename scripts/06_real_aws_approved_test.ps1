# REAL AWS TEST - CHANGES YOUR AWS ACCOUNT. Do NOT run until you have read docs\REAL_AWS_TEST.md and approved each step.
# This script only PRINTS the plan and checks prerequisites; every AWS-changing command is yours to run (listed in the doc).
Write-Host "Read docs\REAL_AWS_TEST.md. Steps that change AWS: (1) create a throw-away security group, (2) open port 22 on it,"
Write-Host "(3) approve the fix with REMEDIATION_MODE=boto3 using a separate cci-remediator profile, (4) delete the throw-away group."
if (-not (Select-String -Path .env -Pattern "^REMEDIATION_MODE=boto3" -Quiet)) { Write-Host "REMEDIATION_MODE is not boto3 in .env: approvals will be DRY-RUN (safe)." }
