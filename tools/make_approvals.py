#!/usr/bin/env python3
"""Write src/aegis/approvals.json: the SHA-256 of every reviewed config file in this release.

Usage: python3 tools/make_approvals.py <repo root>

Rerun after a config change has been reviewed. The package refuses any instruction or
skill file whose hash isn't listed, so an unreviewed edit stops Aegis from starting.
"""
import hashlib
import json
import re
import sys
from pathlib import Path

import yaml

repo = Path(sys.argv[1])
approvals = {"instructions": {}, "skills": {}}
for path in sorted((repo / "config/instructions").glob("*.md")):
    text = path.read_text()
    meta = yaml.safe_load(re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL).group(1))
    approvals["instructions"][f"{meta['name']}@{meta['version']}"] = hashlib.sha256(path.read_bytes()).hexdigest()
for path in sorted((repo / "config/skills").glob("*/SKILL*.md")):
    text = path.read_text()
    meta = yaml.safe_load(re.match(r"^---\n(.*?)\n---\n", text, re.DOTALL).group(1))
    version = (meta.get("metadata") or {}).get("version", "0")
    approvals["skills"][f"{meta['name']}@{version}"] = hashlib.sha256(path.read_bytes()).hexdigest()
out = repo / "src/aegis/approvals.json"
pins = repo / "src/aegis/pinned_tools.json"
if "--pin-tools" in sys.argv:                       # hash the reviewed remediation server's tool schemas
    import asyncio, os
    from langchain_mcp_adapters.client import MultiServerMCPClient
    sys.path.insert(0, str(repo / "src"))
    from aegis.remediation import tool_hash
    client = MultiServerMCPClient({"remediation": {"command": sys.executable,
        "args": [str(repo / "mcp_servers/remediation_server.py")], "transport": "stdio",
        "env": {**os.environ, "AEGIS_SERVER_VARIANT": ""}}})
    tools = asyncio.run(client.get_tools())
    pins.write_text(json.dumps({t.name: tool_hash(t) for t in tools}, indent=2, sort_keys=True) + "\n")
out.write_text(json.dumps(approvals, indent=2, sort_keys=True) + "\n")
print(json.dumps({k: sorted(v) for k, v in approvals.items()}))
