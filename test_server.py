"""End-to-end check: a real MCP client asks for a plan, proves it, then leaves one fix out."""
import asyncio
import json
import sys
from pathlib import Path

from mcp import ClientSession, StdioServerParameters, stdio_client


async def main():
    params = StdioServerParameters(command=sys.executable, args=[str(Path(__file__).with_name("server.py"))])
    async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
        await s.initialize()

        async def call(tool, **args):
            res = await s.call_tool(tool, args)
            text = res.content[0].text
            return json.loads(text) if text.startswith("{") else text

        print("tools:", [t.name for t in (await s.list_tools()).tools])
        assert (await call("easiest_paths", namespace="tenant-001"))["total"] == 46
        plan = await call("plan_fixes", namespace="tenant-001")
        ids = [x["fix_id"] for x in plan["steps"]]
        full = await call("simulate_fixes", namespace="tenant-001", fix_ids=ids)
        assert (full["paths_before"], full["paths_after"]) == (707, 0), full
        skipped = next(x for x in plan["steps"] if "nsenter-pod" in x["change"])
        part = await call("simulate_fixes", namespace="tenant-001", fix_ids=[i for i in ids if i != skipped["fix_id"]])
        print("without the nsenter-pod fix:", part["paths_after"], "paths left")
        assert part["paths_after"] > 0
        print("bad input:", await call("plan_fixes", namespace="nope"))
    print("ok")


asyncio.run(main())
