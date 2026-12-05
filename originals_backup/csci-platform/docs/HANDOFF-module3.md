# Handoff: Module 3 (Security Graph & Attack Paths) -> next role

**Status:** done and tested (34 tests, no AWS needed). Owner: Mohamed Alaa.
**Next role starts from:** the JSON report this module produces (`--out report.json`).
A real example is in `samples/reports/example_report_s1.json`.

## 1. What this module does
Takes two Part 1 snapshots (before / after a change) and the change events, and answers:
*did this change open a new path from the Internet to sensitive data, how bad is the path, and what is the smallest fix?*

```
Part 1: snapshots/*.json  +  SQS change events
        |                       |
        |                 normalizer -> classifier (Part 2, fixed)
        v                       v
        Part 3: graph -> attack paths -> before/after diff -> report.json   <-- you start here
```

## 2. Run it
```bash
python -m unittest tests.test_pipeline                # 34 tests should pass
python -m src.analyze --before samples/sample-snapshot-baseline.json \
                      --after  samples/sample-snapshot-after-s1.json \
                      --events samples/events/raw_events_s1_s2_s3.json --out report.json
# real data: --before <snapshot taken before the change> --after snapshots/latest.json --events <events.jsonl from src/tools/read_events.py --save, or a JSON list>
```
Python 3.9+, no pip packages (networkx is optional, only for `Graph.to_networkx()`). Do not commit real snapshots (they hold account details).

## 3. What you get: `report.json`
| Key | Meaning |
|---|---|
| `summary` | counts: `attack_paths_before/after`, `new`, `removed`, `changed`, `worst_new_path_severity` |
| `new_attack_paths[]` | each: `id`, `nodes[]`, `description`, `exposure`, `target`, `sensitivity`, `access_levels`, **`path_score` (0-100)**, **`path_severity`**, `score_breakdown`, `score_inputs`, `fix_candidates[]` |
| `removed_attack_paths[]`, `changed_attack_paths[]` | same shape; changed has `before` / `after` path_score + path_severity + breakdown |
| `exposure_changes` | `added[]` / `removed[]`: text `what` **plus** machine fields: `resource_type` (`security_group` / `s3_bucket`), `group_id`, `protocol`, `from_port`, `to_port`, `cidr` (SG) or `bucket_name`, `via` (bucket) |
| `access_changes[]` | role -> bucket access widened / narrowed: `role_name`, `bucket_name`, `before`, `after`, `kind`, `policies_before`, `policies_after` (names of the policies that grant it) |
| `events[]` | each classified event + `graph_node`, `related_new_paths[]`, `impact` (plain-English verdict) |
| `current_attack_paths[]` | every path that exists in the AFTER snapshot |
| `warnings[]` | things skipped (unreadable role/bucket, non-API events) |

`fix_candidates[]` (per path): single changes that cut the path, e.g. `{action: revoke_sg_ingress, group_id, protocol, from_port, to_port, cidr, breaks_paths}`;
the first one is the **smallest fix** (cuts the most current paths). This is what a remediation Lambda needs: no text parsing.

Node ids: `internet`, `sg:<group_id>`, `ec2:<instance_id>`, `role:<name>`, `bucket:<name>`.
Python use: `from src.analyze import analyze; report = analyze(before_dict, after_dict, raw_events)`;
graph exports: `build_graph(snapshot).to_networkx()` and `.to_cytoscape()` (proposal stack).

### Two different severities in one report (not a bug)
- `events[].severity` = the **classifier's** label for one API call (S1 -> HIGH).
- `path_score` / `path_severity` = how bad the **resulting attack path** is, on the proposal's scale.
The incident score (grouping changes + GuardDuty findings) is the Risk Engine's job (Role 4); `path_score` is only the path's input to it.

## 4. Path score = the proposal's scale (section 4.1)
Exposure (0-40) + Privilege (0-30) + Data sensitivity (0-20) + Environment (0-10). **Critical >= 90, High 70-89, Medium 40-69, Low < 40.**
The proposal gives ranges only; the mapping of facts to points is **our assumption** (all in the header of `src/graph/attack_paths.py`):
| Part | Points |
|---|---|
| Exposure | admin port (SSH/RDP/all traffic) open to the world, or public bucket = 40; any other port open to the world = 25 |
| Privilege | read = 10, write = 20, +10 if the grant covers every bucket (`Resource "*"`), max 30 |
| Data sensitivity | bucket tag `Sensitivity`: high 20, medium 10, low 3, missing 5 |
| Environment | tag `Environment` on EC2/bucket: prod 10, staging 6, dev/test/lab 3, missing 5 (neutral) |

Worked example S1 (SSH opened to 0.0.0.0/0): `Internet -> csci-web-sg -> web-server -> AppRole -> customer-data`
= 40 + 10 + 20 + 5 = **75 = HIGH** (matches the proposal's Figure 1: "Incident risk: HIGH").
S2 on top (`s3:*` on `*`): customer-data path 75 -> **95 CRITICAL**, plus a new path to `app-assets` (78 HIGH). S3 (public bucket): direct path, 75 HIGH.
`score_breakdown` and `score_inputs` are in every path, so Role 4 can reuse the inputs or change the mapping.

## 5. Open items the team must decide
1. **S2 classification.** `s3:*` on `*` is `IAM_ADMIN_PRIVILEGES_GRANTED`, severity HIGH (full `*` and AdministratorAccess stay CRITICAL). Managed policies `PowerUserAccess`, `IAMFullAccess`, `AmazonS3FullAccess` are HIGH (`RISKY_MANAGED` in `classifier.py`). Keep, or add a separate change type? (Part 2 owner)
2. **Score mapping** above is our assumption; confirm with Role 4 / the proposal's remaining pages.
3. **Real event check.** Verify against real CloudTrail events from the lab: `ModifySecurityGroupRules` (best effort only) and the exact S3 event names (RUNBOOK step 8).
4. **Snapshot timing.** The module needs a snapshot *before* and *after* each change. Suggested for the demo: the Collector runs `discover.py` automatically when a change event arrives from SQS.
5. **Port 443 open to the world.** The classifier says BENIGN ("normal public-service exposure, not an administrative port") but the graph still reports the path if that server reaches sensitive data. That is intended; agree on it as one rule.

## 5b. Known issue from Module 1 (see `infra/lab/events.tf`)
In region eu-north-1 the EventBridge rule may NOT see IAM events (IAM is logged in us-east-1), so scenario S2's `PutRolePolicy` event may never reach the queue.
Module 3 still catches S2 because it compares the two snapshots (`access_changes` / `changed_attack_paths`); only the event-to-path link (`events[]`) would be missing.
Also `AttachGroupPolicy` / `PutGroupPolicy` are not watched (IAM groups are not in the graph anyway).

## 6. Not modelled (known limits)
Permission boundaries, SCPs, bucket-policy denies, NACLs, VPC endpoints, IAM users/groups, role-assumption chains,
IAM `Condition` (only flagged on the edge), account-level Block Public Access (the snapshot only has the bucket-level setting), data stores other than S3.
A public ACL/policy that the bucket's own Block Public Access neutralises is NOT reported as public (so enabling Block Public Access shows as "path removed").

## 7. Where things are
`src/detection/` normalizer + classifier | `src/graph/` builder, attack_paths, diff | `src/analyze.py` CLI |
`samples/` FAKE-id snapshots, raw events, example report | `tests/test_pipeline.py` | `docs/MODULE3-security-graph.md` details.
