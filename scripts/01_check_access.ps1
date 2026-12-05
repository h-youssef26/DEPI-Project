# Run from: cci-platform\integrated.  READ-ONLY probe of every AWS API the platform uses, with profile cci-collector.
# Expected: "OK" lines (or "DENIED" naming exactly which permission is missing; nothing is changed in AWS).
$env:AWS_PROFILE = "cci-collector"; $env:AWS_REGION = "eu-north-1"
python -m cci.cli check-access
