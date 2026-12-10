# Fix this first

**A Kubernetes namespace is compromised. What do you fix first?** This agent finds the easiest attack
paths from there to a critical asset, plans the Kubernetes changes that break them, and proves the
plan on a copy of the graph before recommending it. Then it shows which weakness would do the most damage.

For `tenant-001` in the sample cluster: **707 attack paths, 9 changes, 0 paths left** within the
effort budget. Those 9 changes remove 15 of the graph's 175,843 attacks.

![tenant-001's attack paths after three fixes, with the easiest path left in red](docs/page.png)

## How it uses Relate, and why

- **The question is a path question.** Attackers chain small weaknesses, so the context an agent
  needs is how things connect. `graph.rl` holds 7,212 containers, pods, nodes, identities,
  permission sets, volumes and endpoints, and every attack between them.
- **Cypher 25 keeps it fast enough for a conversation.** Without a limit on effort, the search times
  out (60 s) at 6 hops. With `allReduce` checking the running effort while a path grows, it covers 15
  hops in about 5 s.
- **I use single-file mode because the graph is a read-only snapshot of a cluster.** You can clone the repo and
  query `graph.rl` with no server or loading step. It also makes what-if tests cheap: the agent copies the
  file, removes the attacks a fix would block, and searches again, so the original never changes.

This one query finds the paths, and drops each one as soon as it gets too hard:

```cypher
MATCH (s:Container {namespace: $ns})
MATCH p = ACYCLIC (s) (()-[r:ATTACKS]->(x WHERE x.critical IS NULL OR NOT x.critical)){0,14}
                  ()-[l:ATTACKS]->(:PermissionSet {critical: true})
WHERE allReduce(c = 0.0, e IN r | c + e.w, c <= $budget)
  AND reduce(c = 0.0, e IN r | c + e.w) + l.w <= $budget
RETURN p
```

## Set up

You need **Python 3.10 or newer**: check with `python3 --version`. macOS ships 3.9, and with it `pip install`
fails with "No matching distribution found for mcp". If you have [uv](https://docs.astral.sh/uv/), `uv venv --python 3.12`
creates the environment for you.

**macOS and Linux**

```
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python fixfirst.py plan tenant-001
```

**Windows** (Command Prompt or PowerShell)

```
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python fixfirst.py plan tenant-001
```

Once the environment is active, `python` works on every system.

The last line runs the plan and its proof without an AI model. The Relate store, `graph.rl`, is
included; to rebuild it from `data/`, delete it and run `python build_graph.py`.

## See it in the browser

```
python web.py
```

It prints its address, http://localhost:8000, and opens it in your browser when it can. The page is live on `graph.rl`. Pick a tenant, tick the fixes and watch the paths disappear.
**Test on a copy** makes Relate apply the ticked fixes to a copy of the graph and search again. **How bad?** shows
which tenants can take the whole cluster, and **Why Relate?** shows the query and how the project uses Relate.

**[Try it online](https://bennufire.github.io/hackaton-neo4j-relate/)**: the same page with the saved results for
`tenant-001`, nothing to install. It has no **Test on a copy** button, because GitHub Pages can't run Relate:
run `python web.py` for that.

## Use it from an AI agent

Risk is how easy an attack is and how bad it would be. The agent answers each side through its own MCP
server, and both run on the same Relate store:

- **How easy?** `fix-this-first` is the server I built (`server.py`): it ranks paths by effort, plans the fixes and runs the what-if test.
- **How bad?** `relate` is Relate's own server, read-only: the agent writes its own Cypher to find what would
  do the most damage, or to answer anything else. It needs the [Relate CLI](https://relatedb.ai/docs/get-started/install/).

```json
{"mcpServers": {
  "fix-this-first": {
    "command": "/path/to/hackaton-neo4j-relate/.venv/bin/python",
    "args": ["/path/to/hackaton-neo4j-relate/server.py"]},
  "relate": {
    "command": "relate",
    "args": ["serve", "--mcp", "stdio", "--read-only",
             "--database", "/path/to/hackaton-neo4j-relate/graph.rl"]}}}
```

On Windows, the first command is `C:\\path\\to\\hackaton-neo4j-relate\\.venv\\Scripts\\python.exe`. Your client starts both servers itself. Give the agent [AGENTS.md](AGENTS.md) as its
instructions and ask:

> tenant-001 is compromised. What should I fix first?

Then push back: *"I can't touch nsenter-pod this week. What stays open?"* And ask about
the other side of risk: *"Which weakness in tenant-001 would do the most damage, and how many other tenants have it?"*

| Tool | What it does |
|---|---|
| `list_namespaces` | possible footholds |
| `easiest_paths` | attack paths ranked by effort |
| `plan_fixes` | ordered Kubernetes changes, with side effects |
| `simulate_fixes` | applies fixes to a copy of the graph and counts again |
| `get_schema`, `read_cypher` | Relate's own: look at the graph and query it |

To check the server without an AI client, run `python test_server.py`. It connects as an MCP client, asks for the
plan and tests every step on a copy of the graph. It needs nothing beyond `requirements.txt` and ends with `ok`.

## Look inside the graph

With the Relate CLI, no agent needed:

```
relate --database graph.rl --read-only "MATCH ()-[r:ATTACKS]->() RETURN r.kind AS attack, r.w AS effort, count(*) AS n ORDER BY n DESC"
```

## How the plan is made

Each attack has an effort: 0.5 discovery, 1 one command, 2 a crafted manifest or API call, 3 payloads or
luck. The planner takes the easiest path left, picks the change that breaks a path that easy and the
most paths overall, and repeats. It never proposes deleting roles that Kubernetes or the installed
add-ons need; those paths are broken on the workload side.

## Built with

- **Relate 1.5.0**, embedded through its Python package: a persistent single-file store, read-only opens,
  writable what-if copies, its read-only MCP server, and Cypher 25 (quantified path patterns, `ACYCLIC`, `allReduce`).
- **MCP Python SDK** for the agent's tools, and **KubeHound** for the sample graph.
- **No API key is needed.** The planner and its proof run without a model. For the conversation, use the
  model of your own MCP client.

## Limits

- The effort weights are my example cost model, not a standard.
- "0 paths" means none within the budget. Harder paths can remain.
- The cluster is a vulnerable-by-design test cluster, and the agent recommends changes but never applies them.

## What existed before the hackathon

The dataset (`data/`), the effort weights and the weighted path query come from my earlier project,
[cypher25-kubehound-attack-paths](https://github.com/BennuFire/cypher25-kubehound-attack-paths). New here:
the Relate store, the fix planner, the what-if simulation, the web page, the MCP server and the agent instructions.

## AI tools

The idea, the dataset and the approach to risk are mine, building on my earlier project. I used Claude Code
as my coding assistant to write the code and documentation, while I directed the design, tested it and
made the decisions. It's also the agent in the demo.

## Licenses

Code: MIT. The graph was generated by [KubeHound](https://github.com/DataDog/KubeHound) (Datadog,
Apache-2.0) from my own test cluster. Relate: Apache-2.0. Technique ids are from MITRE ATT&CK®:
© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE
Corporation.
