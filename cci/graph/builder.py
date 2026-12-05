"""
Snapshot (Part 1 contract, docs/snapshot-schema.md v1.0) -> security graph.

Nodes   internet | sg:<group_id> | ec2:<instance_id> | role:<role_name> | bucket:<bucket_name>
Edges   internet -ingress_open->  sg        SG has an ingress rule open to 0.0.0.0/0 or ::/0
        sg       -attached->      ec2       instance is internet-routable (running + public IP +
                                            subnet with route to an IGW) and uses this SG
        ec2      -runs_as->       role      instance profile role
        role     -can_access->    bucket    IAM policies allow s3 read/write on the bucket
        internet -public_access-> bucket    bucket is EFFECTIVELY public (public ACL/policy AND not
                                            neutralised by the bucket's Block Public Access)
Exports: Graph.to_networkx() (proposal stack) and Graph.to_cytoscape() (dashboard).
Limits (not modelled): permission boundaries, SCPs, bucket-policy denies, NACLs, VPC endpoints,
account-level Block Public Access (the snapshot only has the bucket-level setting).
"""
import fnmatch
import json

from ..common import environment_of, sensitivity_of

INTERNET = "internet"
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_CIDRS = ("0.0.0.0/0", "::/0")


def sg_node(i): return f"sg:{i}"
def ec2_node(i): return f"ec2:{i}"
def role_node(i): return f"role:{i}"
def bucket_node(i): return f"bucket:{i}"


class Graph:
    def __init__(self):
        self.nodes, self.edges, self.warnings = {}, {}, []
        self._adj = {}

    def add_node(self, nid, kind, label=None, **attrs):
        self.nodes[nid] = {"id": nid, "kind": kind, "label": label or nid, **attrs}

    def add_edge(self, src, dst, etype, **attrs):
        e = {"src": src, "dst": dst, "type": etype, **attrs}
        self.edges[(src, dst, etype)] = e
        self._adj.setdefault(src, []).append(e)

    def out_edges(self, src):
        return self._adj.get(src, [])

    def to_dict(self):
        return {"nodes": list(self.nodes.values()), "edges": list(self.edges.values()),
                "warnings": self.warnings}

    def to_networkx(self):
        """networkx.DiGraph (the proposal's backend library). networkx is imported lazily: it is optional."""
        try:
            import networkx as nx
        except ImportError as e:  # pragma: no cover
            raise ImportError("pip install networkx to use Graph.to_networkx()") from e
        g = nx.DiGraph()
        for nid, attrs in self.nodes.items():
            g.add_node(nid, **attrs)
        for e in self.edges.values():
            g.add_edge(e["src"], e["dst"], **{k: v for k, v in e.items() if k not in ("src", "dst")})
        return g

    def to_cytoscape(self):
        """Cytoscape.js `elements` (the proposal's dashboard library)."""
        return {"nodes": [{"data": dict(n)} for n in self.nodes.values()],
                "edges": [{"data": {"id": f'{e["src"]}>{e["dst"]}:{e["type"]}', "source": e["src"],
                                    "target": e["dst"], **{k: v for k, v in e.items() if k not in ("src", "dst")}}}
                          for e in self.edges.values()]}


# ------------------------------------------------------------ IAM policy evaluation (S3 only)
def _pol_as_list(v):
    return [] if v is None else ([v] if isinstance(v, str) else list(v))


def _pol_statements(doc):
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except ValueError:
            return []
    st = (doc or {}).get("Statement", [])
    return [st] if isinstance(st, dict) else list(st)


def _match(patterns, value):
    return any(fnmatch.fnmatchcase(value.lower(), p.lower()) for p in patterns)


def _applies(stmt, action, resource):
    acts, nacts = _pol_as_list(stmt.get("Action")), _pol_as_list(stmt.get("NotAction"))
    ress, nress = _pol_as_list(stmt.get("Resource")), _pol_as_list(stmt.get("NotResource"))
    a_ok = _match(acts, action) if acts else bool(nacts) and not _match(nacts, action)
    r_ok = _match(ress, resource) if ress else bool(nress) and not _match(nress, resource)
    return a_ok and r_ok


def role_s3_access(role, bucket):
    """-> (levels, policy_names, conditional, all_buckets).
    levels subset of {read, write, list}; all_buckets = a granting statement uses Resource "*"."""
    docs = [(p["policy_name"], p.get("document")) for p in role.get("attached_policies", [])]
    docs += [(p["policy_name"], p.get("document")) for p in role.get("inline_policies", [])]
    obj, bkt = f"arn:aws:s3:::{bucket}/object", f"arn:aws:s3:::{bucket}"
    checks = {"read": [("s3:GetObject", obj)],
              "write": [("s3:PutObject", obj), ("s3:DeleteObject", obj)],
              "list": [("s3:ListBucket", bkt)]}
    levels, names, conditional, all_buckets = set(), set(), False, False
    for level, pairs in checks.items():
        for action, resource in pairs:
            allowed, denied = False, False
            for pname, doc in docs:
                for st in _pol_statements(doc):
                    if not _applies(st, action, resource):
                        continue
                    if st.get("Effect") == "Deny":
                        denied = True
                    elif st.get("Effect") == "Allow":
                        allowed = True
                        names.add(pname)
                        conditional = conditional or bool(st.get("Condition"))
                        all_buckets = all_buckets or "*" in _pol_as_list(st.get("Resource"))
            if allowed and not denied:
                levels.add(level)
                break
    return sorted(levels), sorted(names), conditional, all_buckets


# ------------------------------------------------------------ network / bucket helpers
def rule_admin_ports(rule):
    if rule.get("protocol") == "-1":
        return sorted(ADMIN_PORTS)
    if rule.get("protocol") in ("tcp", "6") and rule.get("from_port") is not None:
        return [p for p in ADMIN_PORTS if rule["from_port"] <= p <= (rule.get("to_port") or rule["from_port"])]
    return []


def _rule_summary(rule):
    return {"protocol": rule.get("protocol"), "from_port": rule.get("from_port"),
            "to_port": rule.get("to_port"),
            "cidrs": [c for c in rule.get("cidrs", []) + rule.get("ipv6_cidrs", []) if c in OPEN_CIDRS],
            "admin_ports": rule_admin_ports(rule)}


def effective_public_via(bucket):
    """Ways the bucket is *really* public. Block Public Access wins over the ACL/policy:
    IgnorePublicAcls neutralises a public ACL, RestrictPublicBuckets neutralises a public policy."""
    pab = bucket.get("public_access_block") or {}
    via = []
    if bucket.get("acl_is_public") and not pab.get("IgnorePublicAcls"):
        via.append("acl")
    if bucket.get("policy_is_public") and not pab.get("RestrictPublicBuckets"):
        via.append("policy")
    return via


def _environment(tags):
    return environment_of(tags)


# ------------------------------------------------------------ main
def build_graph(snapshot):
    g = Graph()
    res = snapshot.get("resources", {})
    g.add_node(INTERNET, "internet", "Internet")

    buckets = []
    for b in res.get("s3_buckets", []):
        if "error" in b:
            g.warnings.append(f"bucket {b['bucket_name']} unreadable ({b['error']}); skipped")
            continue
        sens = sensitivity_of(b.get("tags"))
        n = bucket_node(b["bucket_name"])
        via = effective_public_via(b)
        g.add_node(n, "bucket", b["bucket_name"], sensitivity=sens, is_public=bool(via),
                   public_but_blocked=bool(b.get("is_public")) and not via,
                   environment=_environment(b.get("tags")))
        buckets.append(b["bucket_name"])
        if via:
            g.add_edge(INTERNET, n, "public_access", via=via)

    roles = {}
    for r in res.get("iam_roles", []):
        if "error" in r:
            g.warnings.append(f"role {r['role_name']} unreadable ({r['error']}); skipped")
            continue
        roles[r["role_name"]] = r
        g.add_node(role_node(r["role_name"]), "role", r["role_name"])
        for b in buckets:
            levels, pols, cond, all_b = role_s3_access(r, b)
            if set(levels) & {"read", "write"}:
                g.add_edge(role_node(r["role_name"]), bucket_node(b), "can_access",
                           levels=levels, policies=pols, conditional=cond, all_buckets=all_b)

    sgs = {}
    for s in res.get("security_groups", []):
        sgs[s["group_id"]] = s
        g.add_node(sg_node(s["group_id"]), "sg", f'{s["name"]} ({s["group_id"]})')
        open_rules = [_rule_summary(r) for r in s.get("rules", [])
                      if r.get("direction") == "ingress" and r.get("open_to_internet")]
        if open_rules:
            g.add_edge(INTERNET, sg_node(s["group_id"]), "ingress_open", rules=open_rules,
                       admin_port=any(r["admin_ports"] for r in open_rules))

    subnets = {s["subnet_id"]: s for s in res.get("subnets", [])}
    for i in res.get("ec2_instances", []):
        if i.get("state") in ("terminated", "shutting-down"):     # gone (or going): must not appear in the current graph
            continue
        sub = subnets.get(i.get("subnet_id"), {})
        routable = (i.get("state") == "running" and bool(i.get("public_ip"))
                    and bool(sub.get("has_internet_route")))
        n = ec2_node(i["instance_id"])
        g.add_node(n, "ec2", i.get("name") or i["instance_id"], state=i.get("state"),
                   public_ip=i.get("public_ip"), internet_routable=routable,
                   environment=_environment(i.get("tags")))
        if routable:
            for sgid in i.get("security_group_ids", []):
                if sgid in sgs:
                    g.add_edge(sg_node(sgid), n, "attached")
        role = i.get("iam_role")
        if role:
            if role in roles:
                g.add_edge(n, role_node(role), "runs_as")
            else:
                g.warnings.append(f"instance {i['instance_id']} uses role {role} that is not in the snapshot")
    return g
