# Module 3: Security Graph & Attack Paths

Built on top of Part 1 (`csci-module1`: snapshot JSON + EventBridge/SQS change feed) and Part 2
(`classifier.py`). Needs only Python 3.9+, no extra packages, no AWS access
(networkx is optional, only for `Graph.to_networkx()`).

```
SQS message (raw EventBridge event, Part 1) -> normalizer -> classifier (Part 2, fixed)
                                                                  |  change_type, severity, resource.id
Snapshot BEFORE + Snapshot AFTER (Part 1, schema v1.0) -> graph -> attack paths -> diff -> report
```

## Run
```bash
# demo on the sample snapshots (scenario S1: SSH opened to the world)
python -m src.analyze --before samples/sample-snapshot-baseline.json \
                      --after  samples/sample-snapshot-after-s1.json \
                      --events samples/events/raw_events_s1_s2_s3.json --out report.json

# real use: keep the snapshot taken before the change, take a new one after it
python src/discovery/discover.py                          # -> snapshots/latest.json (default region eu-north-1)
python -m src.analyze --before snapshots/before.json --after snapshots/latest.json --events events.jsonl

python -m unittest tests.test_pipeline                   # 34 tests
```
Other samples: `after-s2` (S1 + `s3:*` on `*`), `after-s3` (customer-data bucket public).

## Files
| File | Job |
|---|---|
| `src/detection/normalizer.py` | raw EventBridge/SQS event -> classifier shape, adds `resource.id` (sg-id / role / bucket) |
| `src/detection/classifier.py` | Part 2 classifier, fixed (see below). `classify_event()` API unchanged |
| `src/graph/builder.py` | snapshot -> graph (Internet, SG, EC2, Role, Bucket) incl. IAM policy evaluation for S3; `to_networkx()`, `to_cytoscape()` |
| `src/graph/attack_paths.py` | all Internet -> ... -> bucket paths, proposal-scale score, smallest-fix candidates |
| `src/graph/diff.py` | new / removed / changed paths, exposure changes, data-access changes (machine-readable fields) |
| `src/analyze.py` | CLI + `analyze()` function + links each event to the paths it caused |

## What changed in the classifier (found by testing real CloudTrail shapes)
- Crashed on the real `ipRanges: {"items": [...]}` shape; now accepts both shapes. Also `::/0` and all-traffic (`-1`).
- IAM policy documents are JSON *strings* in CloudTrail; the old text match never fired. Now parsed.
- Scenario S2 (`s3:*` on `*`) was missed. Now `IAM_ADMIN_PRIVILEGES_GRANTED`, severity HIGH
  (`Action "*"` on `"*"` stays CRITICAL). **Team decision:** keep S2 under this type, or add a new one?
- Risky AWS-managed policies: AdministratorAccess CRITICAL; PowerUserAccess, IAMFullAccess, AmazonS3FullAccess HIGH.
  Matched on the AWS-managed ARN only (a customer-managed policy with the same name is not flagged).
- S3: real event name `DeleteBucketPublicAccessBlock` added; also `PutBucketPublicAccessBlock` (relaxed), public ACL, public bucket policy.
- Other ports open to the world (e.g. tcp/443) stay BENIGN, with a reason explaining it is normal public-service exposure.
- Failed calls (`errorCode`) are still classified but marked `applied: false`.
- `ModifySecurityGroupRules` is handled best-effort: verify against a real event.

## Graph rules
- Internet-facing EC2 (from Part 1 schema): running + public IP + subnet `has_internet_route` + SG ingress `open_to_internet`.
- Role -> bucket: Allow/Deny evaluation of `s3:GetObject` (read), `s3:PutObject`/`DeleteObject` (write), `s3:ListBucket`, with wildcards.
- Bucket public = public ACL/policy **and not neutralised by Block Public Access**: `IgnorePublicAcls` neutralises a public ACL, `RestrictPublicBuckets` neutralises a public policy.
- Sensitive data: bucket tag `Sensitivity` = high / medium / low.
- **Path score = the proposal's 0-100 scale**: Exposure (0-40) + Privilege (0-30) + Data sensitivity (0-20) + Environment (0-10);
  Critical >= 90, High 70-89, Medium 40-69, Low < 40. The fact-to-points mapping is our assumption, documented in the header of
  `attack_paths.py` and in `HANDOFF-module3.md`; every path carries `score_breakdown` and `score_inputs`.
- `fix_candidates`: single changes that cut a path (revoke the SG rule, block public access, remove the role's S3 access), ranked by how many current paths they cut.

## Report (`--out`) keys
`summary`, `new_attack_paths`, `removed_attack_paths`, `changed_attack_paths`, `exposure_changes`,
`access_changes`, `events[]` (each with `impact`, `graph_node`, `related_new_paths`), `current_attack_paths`, `warnings`.
Field-by-field description: `HANDOFF-module3.md`.

## Limits (not modelled)
Permission boundaries, SCPs, bucket-policy denies, NACLs, VPC endpoints, IAM users/groups, role assumption chains,
IAM policy `Condition` (flagged as `conditional` on the edge only), account-level Block Public Access. Only `s3` data is treated as the target.
