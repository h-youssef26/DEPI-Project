"""
Shared security assessment: ONE function used for every change, whether it came from SQS or from snapshot diff.

Context-aware (not a fixed deny-list): looks at the real snapshot to see whether a security group is attached to an
internet-reachable instance, whether the role/bucket sits on an attack path, bucket sensitivity and environment tags.
Output severity: CRITICAL / HIGH / MEDIUM / LOW / INFORMATIONAL, a 0-100 score, a review status
(expected | requires_review | suspicious | confirmed_high_risk), reasons, impact, recommended actions, and an explicit
incident decision (auto | escalate | none) with its explanation.
"""
import fnmatch
import ipaddress
import json

from ..common import OPEN_CIDRS, SEV_RANK, SEVERITIES, as_list, environment_of, sensitivity_of
from ..graph.attack_paths import find_attack_paths
from ..graph.builder import build_graph
from ..graph.diff import diff_graphs

ADMIN_PORTS = {22: "SSH", 23: "Telnet", 3389: "RDP", 5900: "VNC", 5985: "WinRM", 5986: "WinRM (TLS)"}
DB_PORTS = {1433: "SQL Server", 1521: "Oracle", 3306: "MySQL", 5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis",
            9200: "Elasticsearch", 9300: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB", 2375: "Docker API",
            2376: "Docker API (TLS)", 9042: "Cassandra"}
WEB_PORTS = {80: "HTTP", 443: "HTTPS"}
PRIVESC = ("iam:passrole", "iam:createpolicyversion", "iam:setdefaultpolicyversion", "iam:attachrolepolicy",
           "iam:attachuserpolicy", "iam:putrolepolicy", "iam:putuserpolicy", "iam:updateassumerolepolicy",
           "iam:createaccesskey", "iam:createloginprofile", "iam:updateloginprofile", "iam:addusertogroup",
           "lambda:updatefunctioncode", "sts:assumerole")
BASE = {"INFORMATIONAL": 5, "LOW": 20, "MEDIUM": 45, "HIGH": 72, "CRITICAL": 92}
TOP = {"INFORMATIONAL": 14, "LOW": 39, "MEDIUM": 69, "HIGH": 89, "CRITICAL": 100}
MANAGED_RISK = {"AdministratorAccess": "CRITICAL", "IAMFullAccess": "CRITICAL", "PowerUserAccess": "HIGH",
                "AmazonS3FullAccess": "HIGH", "AmazonEC2FullAccess": "HIGH"}


def bump(sev, n=1):
    return SEVERITIES[min(SEV_RANK[sev] + n, 4)]


class Context:
    """Read-only view of the infrastructure used to judge a change."""

    def __init__(self, after, before=None):
        self.after, self.before = after, before
        self.graph = build_graph(after)
        self.paths = find_attack_paths(self.graph)
        self.delta = diff_graphs(build_graph(before), self.graph) if before else None
        self.new_paths = (self.delta or {}).get("new_attack_paths", [])
        r = after["resources"]
        self.instances, self.buckets = r["ec2_instances"], {b["bucket_name"]: b for b in r["s3_buckets"] if "error" not in b}
        self.roles = {x["role_name"]: x for x in r["iam_roles"]}

    def attached(self, sg):
        return [i for i in self.instances if sg in i.get("security_group_ids", [])]

    def reachable(self, sg):
        return [i for i in self.attached(sg) if self.graph.nodes.get(f"ec2:{i['instance_id']}", {}).get("internet_routable")]

    def paths_through(self, node):
        new_ids = {p["id"] for p in self.new_paths}
        return sorted([p for p in self.paths if node in p["nodes"]], key=lambda p: p["id"] not in new_ids)

    def sensitivity(self, bucket):
        return sensitivity_of((self.buckets.get(bucket) or {}).get("tags"))

    def env(self, bucket):
        return environment_of((self.buckets.get(bucket) or {}).get("tags"))

    def role_instances(self, role):
        return [i for i in self.instances if i.get("iam_role") == role]

    def role_buckets(self, role):
        return [e["dst"].split(":", 1)[1] for e in self.graph.out_edges(f"role:{role}") if e["type"] == "can_access"]

    def account(self):
        return self.after.get("account_id")


# --------------------------------------------------------------------------- policy analysis
def _stmts(doc):
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except ValueError:
            return []
    st = (doc or {}).get("Statement", [])
    return [st] if isinstance(st, dict) else list(st)


def analyze_policy(doc):
    out = {"admin": False, "service_wildcards": [], "privesc": [], "write": False, "any": False, "wide_resource": False}
    for st in _stmts(doc):
        if st.get("Effect") != "Allow":
            continue
        out["any"] = True
        acts = [str(a).lower() for a in as_list(st.get("Action"))]
        wide = "*" in as_list(st.get("Resource"))
        out["wide_resource"] |= wide
        for a in acts:
            if a == "*" and wide:
                out["admin"] = True
            elif a.endswith(":*") or a == "*":
                if wide:
                    out["service_wildcards"].append(a)
            if any(fnmatch.fnmatchcase(p, a) for p in PRIVESC) and (wide or a.startswith("iam:")):
                out["privesc"].append(a)
            if not a.split(":")[-1].startswith(("get", "list", "describe", "head")):
                out["write"] = True
    out["service_wildcards"] = sorted(set(out["service_wildcards"]))
    out["privesc"] = sorted(set(out["privesc"]))
    return out


def _policy_sev(pa):
    if pa["admin"] or any(a == "iam:*" for a in pa["service_wildcards"]):
        return "CRITICAL", "grants full administrator-level permissions"
    if pa["service_wildcards"]:
        return "HIGH", "grants service-wide wildcard permissions on all resources (" + ", ".join(pa["service_wildcards"]) + ")"
    if pa["privesc"]:
        return "HIGH", "contains privilege-escalation capable actions (" + ", ".join(pa["privesc"]) + ")"
    if pa["write"]:
        return "LOW", "grants write permissions" + (" on all resources" if pa["wide_resource"] else "")
    return "INFORMATIONAL", "grants read-only permissions"


# --------------------------------------------------------------------------- port logic
def _ports(a):
    if a.get("protocol") in ("-1", "all"):
        return None
    lo, hi = a.get("from_port"), a.get("to_port")
    if lo is None or hi is None or lo == -1:
        return None
    return (int(lo), int(hi))


def classify_ports(a):
    """-> (kind, label) kind in all|admin|db|web|other"""
    pr = _ports(a)
    if pr is None or (pr[1] - pr[0]) >= 1000:
        return "all", "ALL traffic" if pr is None else f"port range {pr[0]}-{pr[1]}"
    rng = range(pr[0], pr[1] + 1)
    proto = (a.get("protocol") or "tcp").upper()
    hits = [(ADMIN_PORTS[p], p) for p in rng if p in ADMIN_PORTS]
    if hits:
        return "admin", f"{proto} {hits[0][1]} ({hits[0][0]}, administrative access)"
    hits = [(DB_PORTS[p], p) for p in rng if p in DB_PORTS]
    if hits:
        return "db", f"{proto} {hits[0][1]} ({hits[0][0]}, database/data service)"
    if all(p in WEB_PORTS for p in rng):
        return "web", f"{proto} {pr[0]}" + (f"-{pr[1]}" if pr[1] != pr[0] else "") + " (web)"
    label = f"{proto} {pr[0]}" + (f"-{pr[1]}" if pr[1] != pr[0] else "")
    return "other", label


def _cidr_scope(cidr):
    if cidr in OPEN_CIDRS:
        return "world"
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except (ValueError, TypeError):
        return "unknown"
    if net.is_private:
        return "private"
    return "single" if net.prefixlen >= (32 if net.version == 4 else 128) else ("broad" if net.prefixlen <= 16 else "range")


# --------------------------------------------------------------------------- aspect handlers
def _R(sev, reasons, impact="", actions=None, review=None, escalate=False, offending=None, exposure=False):
    return {"severity": sev, "reasons": as_list(reasons), "impact": impact, "actions": actions or [], "review": review,
            "escalate": escalate, "offending": offending or [], "exposure": exposure}


def _sg_rule_added(ctx, ch, a):
    sg = ch["resource_id"]
    if a.get("direction") == "egress":
        wide = a.get("cidr") in OPEN_CIDRS
        return _R("LOW" if wide and classify_ports(a)[0] != "all" else "INFORMATIONAL",
                  f"Outbound rule added to {sg} ({classify_ports(a)[1]} to {a.get('cidr') or 'a security group'}).",
                  "Outbound traffic policy changed; unrestricted egress can ease data exfiltration.",
                  ["Confirm the outbound rule is expected."])
    scope = _cidr_scope(a.get("cidr")) if a.get("cidr") else "sg"
    kind, label = classify_ports(a)
    if scope == "sg":
        return _R("INFORMATIONAL", f"{label} allowed from another security group on {sg}.", "Traffic limited to members of a security group.")
    if scope in ("private", "single", "range"):
        return _R("LOW" if scope == "range" else "INFORMATIONAL", f"{label} allowed from {a['cidr']} ({scope} source) on {sg}.",
                  "Access limited to a restricted source network.", ["Verify the source range is a known network."],
                  review="expected" if scope != "range" else "requires_review")
    if scope == "broad" and kind in ("admin", "db", "all"):
        return _R("MEDIUM", f"{label} allowed from very broad public range {a['cidr']} on {sg}.",
                  "A very large public range can reach a sensitive service.", ["Restrict the source range."], escalate=True)
    if scope != "world":
        return _R("LOW", f"{label} allowed from {a.get('cidr')} on {sg}.", "", review="requires_review")
    # ---- world-open
    reach, att = ctx.reachable(sg), ctx.attached(sg)
    where = (f"attached to internet-reachable instance(s) {', '.join(i['instance_id'] for i in reach)}" if reach else
             f"attached only to instance(s) without a public route ({', '.join(i['instance_id'] for i in att)})" if att
             else "not attached to any instance")
    base = f"{label} is open to the whole internet ({a['cidr']}) on {sg}, {where}."
    off = [{"kind": "sg_rule", "group_id": sg, "protocol": a.get("protocol"), "from_port": a.get("from_port"),
            "to_port": a.get("to_port"), "cidr": a["cidr"]}]
    acts = [f"Revoke {label} from {a['cidr']} on {sg} (dry-run available), or restrict the source to a known CIDR.",
            "Use SSM Session Manager / a VPN or bastion instead of exposing management ports." if kind in ("admin", "all") else
            "Put the service behind a load balancer/WAF or restrict the source range."]
    if kind in ("all", "admin"):
        sev = "CRITICAL" if reach else "HIGH"
        return _R(sev, base, "Anyone on the internet can attempt to reach an administrative service." if reach else
                  "Becomes an internet-facing administrative service as soon as the instance is exposed (public IP + route).",
                  acts, escalate=True, offending=off, exposure=bool(reach))
    if kind == "db":
        return _R("HIGH" if reach else "MEDIUM", base, "A data service is reachable from any IP address." if reach else
                  "Data service port is open to the world on the SG; currently not routable.", acts, escalate=True,
                  offending=off, exposure=bool(reach))
    if kind == "web":
        return _R("LOW", base + " Ports 80/443 are normally expected for public web servers.",
                  "Normal for a public web service; verify the instance is meant to be public.",
                  ["Confirm the instance is intended to serve public web traffic."], review="expected" if reach else "requires_review",
                  offending=off, exposure=bool(reach))
    # other port, e.g. 8080: unknown service -> never ignored
    if reach:
        return _R("MEDIUM", base + " The service behind this port is unknown.",
                  "An unclassified service is reachable from any IPv4 address; it may be an admin console, dev server or API.",
                  acts + ["Identify which service listens on this port and whether it must be public."], review="requires_review",
                  escalate=True, offending=off, exposure=True)
    return _R("LOW", base + " Service unknown, so it is flagged for review.",
              "Potential exposure: becomes reachable if the group is attached to a public instance.", acts, review="requires_review",
              offending=off)


def _instance_sgs_world_open(ctx, sgs):
    worst, why = "INFORMATIONAL", []
    for g in ctx.after["resources"]["security_groups"]:
        if g["group_id"] in sgs:
            for r in g["rules"]:
                if r["direction"] == "ingress" and r.get("open_to_internet"):
                    k, label = classify_ports({"protocol": r.get("protocol"), "from_port": r.get("from_port"), "to_port": r.get("to_port")})
                    s = {"all": "HIGH", "admin": "HIGH", "db": "MEDIUM", "other": "MEDIUM", "web": "LOW"}[k]
                    if SEV_RANK[s] > SEV_RANK[worst]:
                        worst = s
                    why.append(f"{g['group_id']} allows {label} from the internet")
    return worst, why


def _handlers():
    H = {}

    def reg(*kinds):
        def d(fn):
            for k in kinds:
                H[k] = fn
            return fn
        return d

    @reg("sg_rule_added")
    def _(ctx, ch, a): return _sg_rule_added(ctx, ch, a)

    @reg("sg_rule_removed")
    def _(ctx, ch, a):
        world = a.get("cidr") in OPEN_CIDRS
        return _R("INFORMATIONAL", f"Rule removed from {ch['resource_id']}" + (" (a world-open rule: exposure reduced)." if world else "."),
                  "Exposure reduced." if world else "Access narrowed.", review="expected")

    @reg("security_group_created")
    def _(ctx, ch, a): return _R("INFORMATIONAL", f"Security group {ch['resource_id']} created.", "New network boundary; no traffic allowed until rules are added.", review="expected")

    @reg("security_group_deleted")
    def _(ctx, ch, a): return _R("LOW", f"Security group {ch['resource_id']} deleted.", "Instances can no longer use this group.", review="expected")

    @reg("ec2_instance_created")
    def _(ctx, ch, a):
        i = next((x for x in ctx.instances if x["instance_id"] == ch["resource_id"]), None)
        if i and ctx.graph.nodes.get(f"ec2:{i['instance_id']}", {}).get("internet_routable"):
            worst, why = _instance_sgs_world_open(ctx, i.get("security_group_ids", []))
            return _R(max(["MEDIUM", worst], key=SEV_RANK.get), [f"New instance {i['instance_id']} is reachable from the internet (public IP + route)."] + why,
                      "A new internet-facing server was launched.", ["Verify the instance and its security groups are approved."],
                      review="requires_review", escalate=True, exposure=True)
        return _R("INFORMATIONAL", f"New instance {ch['resource_id']} created" + ("." if i else " (details not yet collected)."),
                  "New compute resource; not internet-reachable." if i else "", review="expected")

    @reg("ec2_instance_deleted")
    def _(ctx, ch, a): return _R("INFORMATIONAL", f"Instance {ch['resource_id']} terminated/deleted.", "Resource no longer exists.", review="expected")

    @reg("instance_state_changed")
    def _(ctx, ch, a): return _R("INFORMATIONAL", f"Instance {ch['resource_id']} state: {a.get('from') or '?'} -> {a.get('to')}.", "", review="expected")

    @reg("instance_public_ip_changed")
    def _(ctx, ch, a):
        if not a.get("to"):
            return _R("INFORMATIONAL", f"Public IP removed from {ch['resource_id']}.", "Exposure reduced.", review="expected")
        i = next((x for x in ctx.instances if x["instance_id"] == ch["resource_id"]), None)
        worst, why = _instance_sgs_world_open(ctx, (i or {}).get("security_group_ids", []))
        sev = max(["MEDIUM", worst], key=SEV_RANK.get)
        return _R(sev, [f"Instance {ch['resource_id']} received a public IP ({a['to']})."] + why, "The instance can now be reached from the internet.",
                  ["Confirm the instance must be public; otherwise remove the public IP."], review="requires_review", escalate=True, exposure=True)

    @reg("instance_sg_changed")
    def _(ctx, ch, a):
        sev, why = _instance_sgs_world_open(ctx, a.get("added") or a.get("to") or [])
        return _R(sev if why else "LOW", [f"Security groups of {ch['resource_id']} changed."] + why, "Different network rules now apply to the instance.",
                  ["Review the attached security groups."], review="requires_review" if why else "expected", escalate=SEV_RANK[sev] >= 2)

    @reg("instance_role_changed")
    def _(ctx, ch, a):
        role = ctx.roles.get(a.get("to") or "")
        pa = analyze_policy({"Statement": [s for p in (role or {}).get("inline_policies", []) + (role or {}).get("attached_policies", [])
                                           for s in _stmts(p.get("document"))]}) if role else None
        sev, why = _policy_sev(pa) if pa else ("LOW", "role permissions not known")
        return _R(sev if SEV_RANK[sev] >= 2 else "LOW", f"IAM role/profile {a.get('to')} attached to {ch['resource_id']}; role {why}.",
                  "Code on the instance now inherits the role's permissions.", ["Review the role's permissions."], review="requires_review", escalate=SEV_RANK[sev] >= 2)

    @reg("instance_attributes", "attributes_changed")
    def _(ctx, ch, a):
        sens = ch["resource_type"] in ("iam_role", "iam_policy", "s3_bucket", "security_group")
        return _R("LOW" if sens else "INFORMATIONAL", f"{ch['resource_type']} {ch['resource_id']} attribute(s) changed: {', '.join(a.get('fields') or ['unspecified'])}.", "", review="expected")

    def policy_aspect(ctx, ch, a, doc, label, role=None, arn=None):
        if doc is None and arn:
            name = arn.rsplit("/", 1)[-1]
            if name in MANAGED_RISK:
                sev, why = MANAGED_RISK[name], f"is the powerful managed policy {name}"
            elif arn.startswith("arn:aws:iam::aws:") and any(x in name for x in ("ReadOnly", "ViewOnly", "SecurityAudit")):
                sev, why = "INFORMATIONAL", "is a read-only managed policy"
            elif arn.startswith("arn:aws:iam::aws:"):
                sev, why = "LOW", "is an AWS-managed policy (content not inspected)"
            else:
                sev, why = "MEDIUM", "is a customer-managed policy whose content could not be read"
        elif doc is None:
            sev, why = "MEDIUM", "policy content is unknown"
        else:
            sev, why = _policy_sev(analyze_policy(doc))
        esc = SEV_RANK[sev] >= 2
        exposure, imp = False, "Permissions of this identity changed."
        if role and role in ctx.roles:
            inst = ctx.role_instances(role)
            reach = [i for i in inst if ctx.graph.nodes.get(f"ec2:{i['instance_id']}", {}).get("internet_routable")]
            paths = ctx.paths_through(f"role:{role}")
            if paths and SEV_RANK[sev] >= 1:
                sev, exposure = bump(sev), True
                imp = f"The role sits on an attack path from the internet ({paths[0]['description']})."
            elif reach and SEV_RANK[sev] >= 2:
                sev, exposure = bump(sev), True
                imp = "The role is used by an internet-reachable instance."
        off = []
        if role and role in ctx.roles and SEV_RANK[sev] >= 2:
            off = [{"kind": "inline_policy", "role_name": role, "policy_name": a["policy_name"]}] if a["kind"] == "iam_inline_policy_put" else \
                  [{"kind": "attached_policy", "role_name": role, "policy_arn": a["policy_arn"]}] if a["kind"] == "iam_policy_attached" else \
                  [{"kind": "manual", "event_name": ch.get("event_name") or a["kind"], "target": arn or role}]
        elif SEV_RANK[sev] >= 2:
            off = [{"kind": "manual", "event_name": ch.get("event_name") or a["kind"], "target": arn or role}]
        return _R(sev, f"{label} {why}.", imp, ["Remove or narrow the policy (least privilege) and review who made the change."] if SEV_RANK[sev] >= 2 else [],
                  review="requires_review" if esc else "expected", escalate=esc or exposure, offending=off, exposure=exposure)

    @reg("iam_inline_policy_put")
    def _(ctx, ch, a):
        return policy_aspect(ctx, ch, a, a.get("document") if a.get("document") is not None else None, f"Inline policy '{a['policy_name']}' on {a['role_name']}", role=a["role_name"])

    @reg("iam_policy_attached")
    def _(ctx, ch, a):
        doc = a.get("document")
        if doc is None and a.get("role_name") in ctx.roles:
            doc = next((p.get("document") for p in ctx.roles[a["role_name"]]["attached_policies"] if p.get("policy_arn") == a.get("policy_arn")), None)
        return policy_aspect(ctx, ch, a, doc, f"Managed policy {a.get('policy_arn')} on {a['role_name']}", role=a["role_name"], arn=a.get("policy_arn"))

    @reg("iam_policy_version", "iam_policy_created")
    def _(ctx, ch, a):
        if a["kind"] == "iam_policy_created":
            return _R("LOW", f"IAM policy {ch['resource_id']} created.", "", review="expected")
        return policy_aspect(ctx, ch, dict(a, kind="iam_policy_version"), a.get("document"), f"New version of policy {a.get('policy_arn')}", arn=a.get("policy_arn"))

    @reg("iam_policy_detached", "iam_inline_policy_deleted", "iam_policy_deleted")
    def _(ctx, ch, a): return _R("INFORMATIONAL", f"Permissions removed from {ch['resource_id']} ({a['kind']}).", "Privileges reduced.", review="expected")

    @reg("iam_role_created")
    def _(ctx, ch, a): return _R("LOW", f"IAM role {ch['resource_id']} created.", "New identity that can be assumed.", ["Verify the trust policy."], review="expected")

    @reg("iam_role_deleted")
    def _(ctx, ch, a): return _R("LOW", f"IAM role {ch['resource_id']} deleted.", "", review="expected")

    @reg("iam_trust_changed")
    def _(ctx, ch, a):
        doc, acct, worst, why = a.get("document"), ctx.account(), "INFORMATIONAL", "trust policy changed"
        for st in _stmts(doc):
            if st.get("Effect") != "Allow":
                continue
            pr = st.get("Principal", {})
            aws = as_list(pr.get("AWS")) if isinstance(pr, dict) else as_list(pr)
            for p in aws:
                if p == "*":
                    worst, why = "CRITICAL", "can be assumed by ANY AWS principal (*)"
                elif acct and f":{acct}:" not in str(p) and str(p).startswith("arn:") and SEV_RANK[worst] < 3:
                    worst, why = "HIGH", f"can be assumed by an external account ({p})"
                elif SEV_RANK[worst] < 1:
                    worst, why = "LOW", "can be assumed by principals in this account"
        return _R(worst, f"Trust policy of role {ch['resource_id']} {why}.", "Defines who can obtain this role's permissions.",
                  ["Verify every trusted principal."] if SEV_RANK[worst] >= 2 else [], review="requires_review" if SEV_RANK[worst] >= 2 else "expected",
                  escalate=SEV_RANK[worst] >= 2, offending=[{"kind": "manual", "event_name": "UpdateAssumeRolePolicy", "target": ch["resource_id"]}] if SEV_RANK[worst] >= 2 else [])

    def s3_exposure(ctx, ch, bucket, what, public):
        sens, env = ctx.sensitivity(bucket), ctx.env(bucket)
        paths = [p for p in ctx.paths_through(f"bucket:{bucket}") if len(p["nodes"]) == 2] or ctx.paths_through(f"bucket:{bucket}")
        sev = "CRITICAL" if (sens == "high" or (paths and paths[0]["sensitivity"] == "high")) and public else "HIGH"
        txt = [f"{what} on bucket {bucket}", f"bucket sensitivity is '{sens}'" + (f", environment '{env}'" if env else "")]
        if sens == "unknown":
            txt.append("no sensitivity tag, so it is treated as potentially sensitive")
        return _R(sev, ". ".join(txt) + ".", "Objects in the bucket may be readable by anyone on the internet." if public else
                  "Bucket protections against public access were weakened.", ["Re-enable Block Public Access and remove public statements (dry-run available)."],
                  review="confirmed_high_risk" if sev == "CRITICAL" else "suspicious", escalate=True, exposure=public,
                  offending=[{"kind": "bucket", "bucket_name": bucket, "event_name": ch.get("event_name") or a_kind}])

    a_kind = ""

    @reg("s3_pab")
    def _(ctx, ch, a):
        if not a.get("weakened"):
            return _R("INFORMATIONAL", f"Block Public Access on {a['bucket']} changed without weakening it.", "", review="expected")
        b = ctx.buckets.get(a["bucket"], {})
        pub = bool(b.get("is_public")) or bool(ctx.paths_through(f"bucket:{a['bucket']}"))
        r = s3_exposure(ctx, ch, a["bucket"], "S3 Block Public Access was removed or weakened", pub)
        return r

    @reg("s3_policy_set")
    def _(ctx, ch, a):
        if not a.get("public"):
            return _R("LOW", f"Bucket policy updated on {a['bucket']} (no public principal).", "Bucket access rules changed.", review="expected")
        return s3_exposure(ctx, ch, a["bucket"], "Bucket policy grants access to everyone (Principal *)", True)

    @reg("s3_acl")
    def _(ctx, ch, a):
        if not a.get("public"):
            return _R("INFORMATIONAL", f"ACL changed on {a['bucket']} (not public).", "", review="expected")
        return s3_exposure(ctx, ch, a["bucket"], "Bucket ACL grants public access", True)

    @reg("s3_policy_deleted")
    def _(ctx, ch, a): return _R("INFORMATIONAL", f"Bucket policy of {a['bucket']} deleted.", "Policy-based access removed.", review="expected")

    @reg("s3_tags_changed")
    def _(ctx, ch, a):
        b, aft = sensitivity_of(a.get("before")), sensitivity_of(a.get("after"))
        if a.get("before") and SEV_RANK.get({"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}.get(aft, "INFORMATIONAL"), 0) < SEV_RANK.get({"high": "HIGH", "medium": "MEDIUM", "low": "LOW"}.get(b, "INFORMATIONAL"), 0):
            return _R("MEDIUM", f"Data-classification tag of {a['bucket']} was lowered ({b} -> {aft}).", "Lower sensitivity reduces the risk scoring of this bucket.", ["Confirm the reclassification was approved."], review="requires_review")
        return _R("INFORMATIONAL", f"Tags of bucket {a['bucket']} changed.", "", review="expected")

    @reg("s3_bucket_created")
    def _(ctx, ch, a):
        b = ctx.buckets.get(ch["resource_id"])
        weak = b is not None and not all((b.get("public_access_block") or {}).get(k) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        return _R("MEDIUM" if weak else "INFORMATIONAL", f"Bucket {ch['resource_id']} created" + (" without full Block Public Access." if weak else "."),
                  "New bucket can be made public later." if weak else "", ["Enable all four Block Public Access settings."] if weak else [], review="requires_review" if weak else "expected")

    @reg("s3_bucket_deleted")
    def _(ctx, ch, a): return _R("LOW", f"Bucket {ch['resource_id']} deleted.", "Data and its protections no longer exist.", review="expected")

    @reg("s3_other")
    def _(ctx, ch, a): return _R("LOW", f"S3 configuration changed on {ch['resource_id']} ({a.get('event_name')}).", "", ["Review the change."], review="expected")

    @reg("s3_account_pab")
    def _(ctx, ch, a): return _R("HIGH", "Account-level S3 Block Public Access was changed or removed.", "Account-wide protection against public buckets is weakened.", ["Re-enable account-level Block Public Access."], review="suspicious", escalate=True,
                                  offending=[{"kind": "manual", "event_name": "DeleteAccountPublicAccessBlock", "target": "account"}])

    @reg("subnet_created", "subnet_deleted", "vpc_created", "vpc_deleted", "route_table_created", "route_table_deleted",
         "network_interface_created", "network_interface_deleted")
    def _(ctx, ch, a):
        deleted = a["kind"].endswith("deleted")
        return _R("LOW" if deleted and ch["resource_type"] in ("vpc", "subnet") else "INFORMATIONAL", f"{ch['resource_type']} {ch['resource_id']} {'deleted' if deleted else 'created'}.", "", review="expected")

    @reg("subnet_public_ip_default", "subnet_internet_route")
    def _(ctx, ch, a):
        if a.get("to") not in (True, "true", "True"):
            return _R("INFORMATIONAL", f"Subnet {ch['resource_id']} exposure setting reduced.", "", review="expected")
        n = [i for i in ctx.instances if i.get("subnet_id") == ch["resource_id"]]
        return _R("MEDIUM" if n else "LOW", f"Subnet {ch['resource_id']} now {'auto-assigns public IPs' if a['kind'] == 'subnet_public_ip_default' else 'has a route to the internet'}; {len(n)} instance(s) in it.",
                  "Instances in this subnet can become internet-facing.", ["Verify the subnet is meant to be public."], review="requires_review", escalate=bool(n))

    @reg("internet_gateway_attach", "internet_gateway_create", "internet_gateway_detach", "internet_gateway_delete")
    def _(ctx, ch, a):
        att = a["kind"].endswith("attach") or a["kind"].endswith("create")
        return _R("MEDIUM" if att else "LOW", f"Internet gateway {a.get('gateway') or ''} {a['kind'].rsplit('_', 1)[-1]}ed on {ch['resource_id']}.",
                  "VPC may gain internet connectivity." if att else "VPC lost internet connectivity.", review="requires_review" if att else "expected")

    @reg("route_added", "route_removed")
    def _(ctx, ch, a):
        if a["kind"] == "route_removed":
            return _R("LOW" if str(a.get("target") or "").startswith("igw") else "INFORMATIONAL", f"Route {a.get('destination')} removed from {a['route_table']}.", "", review="expected")
        igw = a.get("destination") in OPEN_CIDRS and str(a.get("target") or "").startswith("igw")
        if igw:
            subs = {x["subnet_id"] for x in ctx.after["resources"]["route_tables"] if x["route_table_id"] == a["route_table"] for x in x.get("associations", []) if x.get("subnet_id")}
            hosts = [i for i in ctx.instances if i.get("subnet_id") in subs or not subs]
            return _R("HIGH" if hosts else "MEDIUM", f"Default route 0.0.0.0/0 to internet gateway {a['target']} added to {a['route_table']}.",
                      "Subnets using this route table become internet-routable.", ["Verify that this route table is meant to be public."], review="suspicious" if hosts else "requires_review", escalate=True, exposure=bool(hosts))
        return _R("LOW", f"Route {a.get('destination')} -> {a.get('target')} added to {a['route_table']}.", "Network traffic path changed.", review="expected")

    @reg("route_table_association_changed")
    def _(ctx, ch, a): return _R("LOW", f"Route table association changed ({a.get('route_table')}).", "Subnet routing may have changed.", review="expected")

    @reg("eni_public_ip_changed")
    def _(ctx, ch, a):
        return _R("MEDIUM" if a.get("to") else "INFORMATIONAL", f"Network interface {ch['resource_id']} public IP: {a.get('from')} -> {a.get('to')}.", "Interface may be reachable from the internet." if a.get("to") else "", review="requires_review" if a.get("to") else "expected", escalate=bool(a.get("to")))

    @reg("eni_sg_changed")
    def _(ctx, ch, a):
        sev, why = _instance_sgs_world_open(ctx, a.get("to") or [])
        return _R(sev if why else "LOW", [f"Security groups of {ch['resource_id']} changed."] + why, "", review="requires_review" if why else "expected", escalate=SEV_RANK[sev] >= 2)

    @reg("generic_api_call")
    def _(ctx, ch, a): return _R("INFORMATIONAL", f"{a.get('event_name')} was called (no specific rule for this API; recorded for history).", "", review="expected")

    return H


HANDLERS = _handlers()


def assess_change(ch, ctx):
    """-> assessment dict (stored on the change). `ch` is a change record with `aspects`."""
    results = []
    for a in ch.get("aspects", []):
        h = HANDLERS.get(a["kind"])
        results.append(h(ctx, ch, a) if h else _R("INFORMATIONAL", f"{a['kind']} (no specific rule)", "", review="expected"))
    if not results:
        results = [_R("INFORMATIONAL", "No assessable aspect.", "", review="expected")]
    # attack-path awareness: a world-open rule on a group that sits on an internet -> data path is at least HIGH
    if ch["resource_type"] == "security_group" and any(o.get("kind") == "sg_rule" for r in results for o in r["offending"]):
        paths = ctx.paths_through(f"sg:{ch['resource_id']}")
        if paths:
            sens = paths[0]["sensitivity"] == "high"
            results.append(_R("HIGH", f"Attack path: the internet can now reach {paths[0]['target'].split(':', 1)[1]} through this security group ({paths[0]['description']}).",
                              "Compromising the exposed instance leads to " + ("SENSITIVE data." if sens else "bucket data."),
                              ["Close the exposed port first; then review the instance role's S3 permissions."], escalate=True, exposure=True,
                              offending=[o for r in results for o in r["offending"]]))
    sev = max((r["severity"] for r in results), key=SEV_RANK.get)
    top = [r for r in results if r["severity"] == sev]
    reasons, actions, offending = [], [], []
    for r in sorted(results, key=lambda r: -SEV_RANK[r["severity"]]):
        reasons += [x for x in r["reasons"] if x not in reasons]
        actions += [x for x in r["actions"] if x not in actions]
        offending += r["offending"] if SEV_RANK[r["severity"]] >= 1 else []
    exposure = any(r["exposure"] for r in results)
    # score within the severity band
    adj = 0
    for b in [e["bucket_name"] for e in offending if e.get("kind") == "bucket"]:
        adj += 4 if ctx.sensitivity(b) == "high" else 0
        adj += 3 if ctx.env(b) in ("prod", "production") else 0
    adj += 4 if exposure else 0
    score = min(BASE[sev] + adj, TOP[sev])
    esc = any(r["escalate"] for r in top)
    review = next((r["review"] for r in top if r["review"]), None)
    if sev == "CRITICAL":
        review = "confirmed_high_risk" if (exposure or review == "confirmed_high_risk") else "suspicious"
    elif sev == "HIGH":
        review = review if review in ("suspicious", "confirmed_high_risk") else "suspicious"
    elif sev == "MEDIUM":
        review = "requires_review"
    else:
        review = review or "expected"
    if sev in ("CRITICAL", "HIGH"):
        policy, why = "auto", f"{sev.title()}-risk change: incident created automatically."
    elif sev == "MEDIUM" and esc:
        policy, why = "escalate", "Medium risk with real exposure/privilege indicators: escalated to an incident for investigation."
    elif sev == "MEDIUM":
        policy, why = "none", "Medium risk without confirmed exposure: kept in the review queue (not escalated)."
    elif review == "requires_review":
        policy, why = "none", (f"{sev.title()} risk, flagged for analyst review (context unknown or not currently exposed): recorded, "
                               "no incident opened. Use 'Escalate to incident' if it needs investigation.")
    else:
        policy, why = "none", f"{sev.title()} risk: recorded in change history only (no incident needed)."
    return {"severity": sev, "risk_score": score, "review_status": review,
            "category": "security_relevant" if SEV_RANK[sev] >= 2 or review != "expected" else "informational",
            "reasons": reasons, "impact": next((r["impact"] for r in top if r["impact"]), ""),
            "recommended_actions": actions, "offending": offending, "incident_policy": policy, "incident_decision": why,
            "exposure": exposure}
