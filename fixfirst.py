"""Fix this first: rank a tenant's attack paths by effort, plan real fixes, easiest attacks first, and
prove them.

    python fixfirst.py paths tenant-001 --budget 3
    python fixfirst.py plan  tenant-001 --budget 4     # plans, then verifies on a copy of the graph

graph.rl is only ever opened read-only. Simulations delete attacks from a temporary copy.
"""
import argparse
import shutil
import tempfile
from collections import defaultdict
from pathlib import Path

import relate

STORE = Path(__file__).resolve().parent / "graph.rl"
MAX_BUDGET = 5
TIMEOUT = 120

# Loop-free paths from the tenant's containers to the first critical permission set. allReduce
# drops a path as soon as its effort passes the budget, which is what makes 15 hops possible.
PATHS = """
MATCH (s:Container {namespace: $ns})
MATCH p = ACYCLIC (s) (()-[r:ATTACKS]->(x WHERE x.critical IS NULL OR NOT x.critical)){0,14}
                  ()-[l:ATTACKS]->(:PermissionSet {critical: true})
WHERE allReduce(c = 0.0, e IN r | c + e.w, c <= $budget)
  AND reduce(c = 0.0, e IN r | c + e.w) + l.w <= $budget
RETURN [n IN nodes(p) | {id: n.id, label: labels(n)[1], name: n.name, namespace: n.namespace,
                         pod: n.pod, type: n.type, role: n.role, roleBinding: n.roleBinding}] AS nodes,
       [e IN relationships(p) | {kind: e.kind, technique: e.techniqueId, w: e.w}] AS attacks"""

# Roles that Kubernetes or a platform add-on needs. Removing them breaks the cluster, so for
# these paths the fix has to be on the workload side.
PLATFORM = ("system:", "kubeadm:", "cluster-admin", "kindnet", "local-path-provisioner",
            "argocd", "cert-manager", "ingress-nginx", "kube-prometheus", "prometheus")

# What each fix changes in Kubernetes, and the attacks it removes from the graph. Order breaks ties.
FIXES = {
    "harden": ("Remove privileged, hostPID, extra capabilities and the /var/log host mount from pod {t}",
               "Check that the workload really runs without host access.",
               """MATCH (c:Container {id: $id})-[r:ATTACKS]->(:Node) WHERE r.kind STARTS WITH 'CE_' DELETE r"""),
    "unmount": ("Remove the hostPath volumes from pod {t}",
                "Anything the pod reads from or writes to the host stops working.",
                """MATCH (:Container {id: $id})-[r:ATTACKS {kind: 'VOLUME_DISCOVER'}]->(:Volume {type: 'HostPath'}) DELETE r"""),
    "unbind": ("Delete role binding {t}, or narrow its role",
               "Every identity in the binding loses these rights.",
               """MATCH (:Identity)-[r:ATTACKS {kind: 'PERMISSION_DISCOVER'}]->(:PermissionSet {id: $id}) DELETE r"""),
    "no-token": ("Set automountServiceAccountToken: false on pod {t}",
                 "Breaks the pod if it calls the Kubernetes API.",
                 """MATCH (:Container {id: $id})-[r:ATTACKS {kind: 'IDENTITY_ASSUME'}]->(:Identity) DELETE r""",
                 """MATCH (:Container {id: $id})-[:ATTACKS {kind: 'VOLUME_DISCOVER'}]->(v:Volume {type: 'Projected'})
                    MATCH (v)-[r:ATTACKS {kind: 'TOKEN_STEAL'}]->() DELETE r"""),
}


def connect(path=STORE, read_only=True):
    if not Path(path).exists():
        raise FileNotFoundError("graph.rl not found: run python build_graph.py first")
    db = relate.connect(str(path), read_only=read_only)
    db.statement_timeout = TIMEOUT
    return db


def find_paths(db, namespace, budget):
    """Every path within the budget, easiest first."""
    if not 0 < budget <= MAX_BUDGET:
        raise ValueError(f"budget must be above 0 and at most {MAX_BUDGET}")
    if not db.execute("MATCH (c:Container {namespace: $ns}) RETURN count(c) AS n", {"ns": namespace}).fetchall()[0]["n"]:
        raise ValueError(f"no containers in namespace {namespace!r}")
    rows = db.execute(PATHS, {"ns": namespace, "budget": float(budget)}).fetchall()
    paths = [{"effort": sum(a["w"] for a in r["attacks"]), "nodes": r["nodes"], "attacks": r["attacks"]}
             for r in rows]
    return sorted(paths, key=lambda p: (p["effort"], len(p["attacks"]), [n["name"] for n in p["nodes"]]))


def to_admin(path):
    """Does the path end at the cluster-admin role, i.e. full control of the cluster?"""
    return path["nodes"][-1]["role"] == "cluster-admin"


def describe(path):
    out = path["nodes"][0]["name"]
    for a, n in zip(path["attacks"], path["nodes"][1:]):
        out += f" -[{a['kind']} {a['technique']}]-> {n['name']}"
    return out


def token_owners(db):
    """Projected token volume -> the containers that mount it."""
    owners = defaultdict(list)
    for r in db.execute("""MATCH (c:Container)-[:ATTACKS {kind: 'VOLUME_DISCOVER'}]->(v:Volume {type: 'Projected'})
                           RETURN v.id AS v, c.id AS id, c.namespace AS namespace, c.pod AS pod""").fetchall():
        owners[r["v"]].append(r)
    return owners


def fixes_for(path, owners, namespace):
    """The fixes that break this path: {fix id: target name}."""
    fixes = {}
    for a, src, dst in zip(path["attacks"], path["nodes"], path["nodes"][1:]):
        kind, pod = a["kind"], f"{src['namespace']}/{src['pod']}"
        if kind.startswith("CE_"):
            fixes[f"harden:{src['id']}"] = pod
        elif kind == "VOLUME_DISCOVER" and dst["type"] == "HostPath":
            fixes[f"unmount:{src['id']}"] = pod
        elif kind == "IDENTITY_ASSUME" and src["label"] == "Container":
            fixes[f"no-token:{src['id']}"] = pod
        elif kind == "TOKEN_STEAL":
            for c in owners[src["id"]]:
                if c["namespace"] == namespace:      # other tenants' pods aren't this tenant's to change
                    fixes[f"no-token:{c['id']}"] = f"{c['namespace']}/{c['pod']}"
        elif kind == "PERMISSION_DISCOVER" and not (dst["role"].startswith(PLATFORM)
                                                    or dst["roleBinding"].startswith(PLATFORM)):
            fixes[f"unbind:{dst['id']}"] = f"{dst['roleBinding']} (role {dst['role']})"
    return fixes


def plan(db, namespace, budget, max_fixes=10, paths=None):
    """Easiest attacks first: take the easiest path left and pick, among the fixes that break a path
    that easy, the one that breaks the most paths overall. Repeat."""
    paths = find_paths(db, namespace, budget) if paths is None else paths
    owners, names = token_owners(db), {}
    left = []
    for p in paths:
        f = fixes_for(p, owners, namespace)
        names.update(f)
        left.append((p, set(f)))
    unfixable = [p for p, f in left if not f]
    left = [(p, f) for p, f in left if f]
    order, steps = list(FIXES), []
    while left and len(steps) < max_fixes:
        easiest = left[0][0]["effort"]
        candidates = set().union(*(f for p, f in left if p["effort"] == easiest))
        fix = min(candidates, key=lambda c: (-sum(c in f for _, f in left), order.index(c.split(":")[0]), c))
        blocked = [p for p, f in left if fix in f]
        left = [(p, f) for p, f in left if fix not in f]
        remaining = [p for p, _ in left] + unfixable
        change, caution = FIXES[fix.split(":")[0]][:2]
        steps.append({"fix_id": fix, "change": change.format(t=names[fix]), "caution": caution,
                      "easiest_path_effort": blocked[0]["effort"], "easiest_path": describe(blocked[0]),
                      "paths_blocked": len(blocked), "paths_left": len(remaining),
                      "cluster_admin_paths_left": sum(map(to_admin, remaining))})
    result = {"namespace": namespace, "budget": budget, "paths_before": len(paths),
              "cluster_admin_paths_before": sum(map(to_admin, paths)), "steps": steps,
              "paths_without_a_safe_fix": len(unfixable)}
    if any(s["fix_id"].startswith(("harden:", "unmount:")) for s in steps):
        result["keep_it_fixed"] = (
            f"Enforce the 'baseline' Pod Security standard on namespace {namespace}, so pods with host access "
            "can't come back. It doesn't evict running pods, and it blocks any pod that needs host access.")
    return result


def simulate(namespace, fix_ids, budget, before=None):
    """Apply the fixes to a temporary copy of the graph and search again."""
    for fix in fix_ids:
        if fix.partition(":")[0] not in FIXES:
            raise ValueError(f"unknown fix id {fix!r}: use the fix_id values from the plan")
    if before is None:
        db = connect()
        before = len(find_paths(db, namespace, budget))
        db.close()
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "what-if.rl"
        shutil.copyfile(STORE, copy)
        db = connect(copy, read_only=False)
        try:
            count = "MATCH ()-[r:ATTACKS]->() RETURN count(r) AS n"
            total = db.execute(count).fetchall()[0]["n"]
            for fix in fix_ids:
                kind, _, node = fix.partition(":")
                for statement in FIXES[kind][2:]:
                    db.execute(statement, {"id": node})
            removed = total - db.execute(count).fetchall()[0]["n"]
            after = find_paths(db, namespace, budget)
        finally:
            db.close()
    return {"paths_before": before, "paths_after": len(after),
            "cluster_admin_paths_after": sum(map(to_admin, after)), "attacks_removed": removed,
            "easiest_remaining": [{"effort": p["effort"], "path": describe(p)} for p in after[:3]]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=["paths", "plan"])
    ap.add_argument("namespace")
    ap.add_argument("--budget", type=float, default=4)
    args = ap.parse_args()
    db = connect()
    if args.command == "paths":
        paths = find_paths(db, args.namespace, args.budget)
        print(f"{len(paths)} paths within effort {args.budget:g}; the easiest 10:")
        for p in paths[:10]:
            print(f"  {p['effort']:>4}  {describe(p)}")
        return
    result = plan(db, args.namespace, args.budget)
    db.close()
    print(f"{args.namespace}: {result['paths_before']} paths to a critical asset within effort {args.budget:g}, "
          f"{result['cluster_admin_paths_before']} of them to cluster-admin\n")
    for i, s in enumerate(result["steps"], 1):
        print(f"{i}. {s['change']}\n   easiest attack: effort {s['easiest_path_effort']:g}. Blocks {s['paths_blocked']} paths, "
              f"{s['paths_left']} left ({s['cluster_admin_paths_left']} to cluster-admin). {s['caution']}")
    if "keep_it_fixed" in result:
        print(f"\nThen: {result['keep_it_fixed']}")
    check = simulate(args.namespace, [s["fix_id"] for s in result["steps"]], args.budget, result["paths_before"])
    print(f"\nVerified on a copy of the graph: {check['paths_before']} -> {check['paths_after']} paths")


if __name__ == "__main__":
    main()
