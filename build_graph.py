"""Build graph.rl, the persistent Relate store, from data/ (about 10 s)."""
import gzip
import json
from collections import defaultdict
from pathlib import Path

import relate

HERE = Path(__file__).resolve().parent
STORE = HERE / "graph.rl"


def read(name):
    with gzip.open(HERE / "data" / f"{name}.jsonl.gz", "rt", encoding="utf-8") as f:
        return [json.loads(line) for line in f]


def main():
    if STORE.exists():
        raise SystemExit(f"{STORE} already exists; delete it first to rebuild")
    weights = json.loads((HERE / "data" / "weights.json").read_text())
    db = relate.connect(str(STORE))
    db.execute("CREATE CONSTRAINT kubehound_id FOR (n:KubeHound) REQUIRE n.id IS UNIQUE")
    by_label = defaultdict(list)
    for n in read("nodes"):
        by_label[n["label"]].append(n)
    for label, rows in by_label.items():
        db.execute(f"UNWIND $rows AS row CREATE (n:KubeHound:{label} {{id: row.id}}) SET n += row.props",
                   {"rows": rows})
    attacks = [{"from": a["from"], "to": a["to"], "kind": a["kind"], "techniqueId": a["techniqueId"],
                "w": float(weights[a["kind"]])} for a in read("attacks")]
    for i in range(0, len(attacks), 5000):
        db.execute("""UNWIND $rows AS row
            MATCH (a:KubeHound {id: row.from}), (b:KubeHound {id: row.to})
            CREATE (a)-[:ATTACKS {kind: row.kind, techniqueId: row.techniqueId, w: row.w}]->(b)""",
                   {"rows": attacks[i:i + 5000]})
    db.close()
    print(f"{STORE.name}: {sum(map(len, by_label.values()))} nodes, {len(attacks)} attacks")


if __name__ == "__main__":
    main()
