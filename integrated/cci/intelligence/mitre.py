"""MITRE ATT&CK tags per change type (numbers per design 7.x; re-check at attack.mitre.org before delivery)."""
TAGS = {
    "SG_ADMIN_PORT_OPEN": [("T1133", "External Remote Services"), ("T1190", "Exploit Public-Facing Application")],
    "IAM_OVERPERMISSIVE": [("T1098", "Account Manipulation")],
    "S3_PUBLIC": [("T1530", "Data from Cloud Storage")],
}
PAB_REMOVED = ("T1562", "Impair Defenses")


def tags_for(events):
    seen, out = set(), []
    for e in events:
        pairs = list(TAGS.get(e.get("change_type"), []))
        if e.get("event_name") in ("DeleteBucketPublicAccessBlock", "PutBucketPublicAccessBlock", "DeletePublicAccessBlock"):
            pairs.append(PAB_REMOVED)
        for tid, name in pairs:
            if tid not in seen:
                seen.add(tid)
                out.append({"id": tid, "name": name})
    return out


def tags_for_changes(changes):
    out, seen = [], set()
    def add(i, n):
        if i not in seen:
            seen.add(i); out.append({"id": i, "name": n})
    for c in changes:
        for a in c.get("aspects", []):
            k = a["kind"]
            if k == "sg_rule_added" and a.get("cidr") in ("0.0.0.0/0", "::/0"):
                add("T1133", "External Remote Services"); add("T1190", "Exploit Public-Facing Application")
            elif k in ("iam_inline_policy_put", "iam_policy_attached", "iam_policy_version", "iam_trust_changed", "instance_role_changed"):
                add("T1098", "Account Manipulation")
            elif k in ("s3_policy_set", "s3_acl", "s3_pab"):
                add("T1530", "Data from Cloud Storage")
                if k == "s3_pab" and a.get("weakened"):
                    add(*PAB_REMOVED)
            elif k in ("route_added", "internet_gateway_attach", "subnet_internet_route"):
                add("T1562", "Impair Defenses")
    return out
