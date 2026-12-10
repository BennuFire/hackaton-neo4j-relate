"""The plan as an interactive page, live on graph.rl.

    python web.py                            # http://localhost:8000
    python web.py --export docs/index.html   # one tenant as a single file that needs no server
"""
import argparse
import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import fixfirst

PAGE = Path(__file__).with_name("page.html")
BUDGETS = (2, 3, 4)
LOCK = threading.Lock()     # one search at a time

# How bad, whatever the effort: accounts that can bind themselves to cluster-admin, and pods that can
# escape to their node.
TO_CLUSTER = """
MATCH (c:Container)-[:ATTACKS {kind: 'IDENTITY_ASSUME'}]->(i:Identity)
      -[:ATTACKS {kind: 'PERMISSION_DISCOVER'}]->(p:PermissionSet)
      -[:ATTACKS {kind: 'ROLE_BIND'}]->(:PermissionSet {role: 'cluster-admin'})
WHERE c.tenant = c.namespace
RETURN DISTINCT c.namespace AS tenant, i.name AS account, p.roleBinding AS binding ORDER BY tenant, account"""
TO_NODE = """
MATCH (c:Container)-[r:ATTACKS]->(:Node) WHERE r.kind STARTS WITH 'CE_' AND c.tenant = c.namespace
RETURN DISTINCT c.namespace AS tenant, c.pod AS pod ORDER BY tenant, pod"""
TENANTS = "MATCH (c:Container) WHERE c.tenant = c.namespace RETURN DISTINCT c.tenant AS tenant ORDER BY tenant"


def query(db, statement):
    return [dict(r) for r in db.execute(statement).fetchall()]


def damage():
    """Every tenant, with the accounts that can take the cluster and the pods that can take a node."""
    db = fixfirst.connect()
    try:
        tenants = {r["tenant"]: {"name": r["tenant"], "cluster": [], "node": []} for r in query(db, TENANTS)}
        for r in query(db, TO_CLUSTER):
            tenants[r["tenant"]]["cluster"].append([r["account"], r["binding"]])
        for r in query(db, TO_NODE):
            tenants[r["tenant"]]["node"].append(r["pod"])
        return list(tenants.values())
    finally:
        db.close()


def tenant(namespace, budget):
    """The tenant's paths and plan. Each path lists the steps that break it, so the page can count."""
    db = fixfirst.connect()
    try:
        paths, owners = fixfirst.find_paths(db, namespace, budget), fixfirst.token_owners(db)
        plan = fixfirst.plan(db, namespace, budget, max_fixes=50, paths=paths)
    finally:
        db.close()
    step = {s["fix_id"]: i for i, s in enumerate(plan["steps"])}
    nodes, edges, out, targets = {}, {}, [], {}
    for p in paths:
        ids = []
        for n in p["nodes"]:
            nodes.setdefault(n["id"], {"i": len(nodes), "label": n["label"], "name": n["name"], "type": n["type"],
                                       "namespace": n["namespace"], "role": n["role"]})
        for a, s, d in zip(p["attacks"], p["nodes"], p["nodes"][1:]):
            key = (nodes[s["id"]]["i"], nodes[d["id"]]["i"], a["kind"], a["technique"])
            ids.append(edges.setdefault(key, len(edges)))
        fixes = fixfirst.fixes_for(p, owners, namespace)
        targets.update(fixes)
        out.append({"w": p["effort"], "e": ids, "f": sorted(step[f] for f in fixes if f in step),
                    "admin": fixfirst.to_admin(p)})
    return {"namespace": namespace, "budget": budget, "nodes": list(nodes.values()), "edges": list(edges),
            "paths": out, "steps": [{"id": s["fix_id"], "target": targets[s["fix_id"]], "change": s["change"],
                                     "caution": s["caution"]} for s in plan["steps"]]}


class Handler(BaseHTTPRequestHandler):
    def reply(self, body, kind="application/json", status=200):
        data = (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status)
        self.send_header("Content-Type", f"{kind}; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def run(self, work):
        try:
            with LOCK:
                result = work()
            self.reply(result)
        except (ValueError, KeyError, TypeError, AttributeError, FileNotFoundError, fixfirst.relate.Error) as e:
            self.reply({"error": str(e)}, status=400)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self.reply(PAGE.read_text(encoding="utf-8"), "text/html")
        elif url.path == "/api/damage":
            self.run(damage)
        elif url.path == "/api/tenant":
            q = parse_qs(url.query)
            self.run(lambda: tenant(q["namespace"][0], check(q["budget"][0])))
        else:
            self.reply({"error": "not found"}, status=404)

    def do_POST(self):
        if self.path != "/api/simulate" or self.headers.get_content_type() != "application/json":
            return self.reply({"error": "not found"}, status=404)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))

        def work():
            q = json.loads(body)
            return fixfirst.simulate(q["namespace"], q["fixes"], check(q["budget"]), before=q["before"])
        self.run(work)

    def log_message(self, *args):
        pass


def check(budget):
    if float(budget) not in BUDGETS:
        raise ValueError(f"budget must be one of {BUDGETS}")
    return float(budget)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--export", type=Path, help="write a single-file page for one tenant and stop")
    ap.add_argument("--tenant", default="tenant-001", help="the tenant to export")
    args = ap.parse_args()
    if args.export:
        saved = json.dumps({"damage": damage(), "tenant": tenant(args.tenant, 4.0)},
                           separators=(",", ":")).replace("<", "\\u003c")
        args.export.parent.mkdir(parents=True, exist_ok=True)
        args.export.write_text(PAGE.read_text(encoding="utf-8").replace("const SAVED = null", f"const SAVED = {saved}"),
                               encoding="utf-8", newline="\n")
        return print(f"wrote {args.export}")
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    url = f"http://localhost:{args.port}"
    print(f"Fix this first is running at {url}  (Ctrl+C to stop)", flush=True)
    webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
