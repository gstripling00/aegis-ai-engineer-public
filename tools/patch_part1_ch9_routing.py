"""Chapter 9 in notebooks/part1_one_agent.ipynb: Coordinating the Agent Team.

Replaces any earlier "# Chapter 9" section and keeps later chapters. Code comes from tools/ch09_cells.py,
split at each '# --- Step 9.x' marker; the console cells (Step 9.17) come from tools/ch09_console_cells.py.
"""
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "notebooks" / "part1_one_agent.ipynb"
SRC = ROOT / "tools" / "ch09_cells.py"
CONSOLE = ROOT / "tools" / "ch09_console_cells.py"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


INTRO = """
# Chapter 9: Coordinating the Agent Team: Routing, Approval, and Handoffs

Chapter 8 left Aegis with validated findings for ALT-1801 and no one to act on them. This lab adds the last two agents and routes work to them. A router sits in front of the team: policy first, then rules, then routing by meaning with a confidence and a margin set from labeled data, then a person. Remediation proposes a containment plan that code checks before an analyst sees it. Approved actions run through an MCP server, which Aegis watches for change, and a password reset goes to the identity team's own agent over A2A. Reporting writes one report per audience behind a disclosure boundary that code checks. The team of four then runs end to end, with an analyst approving, retries and fallbacks for calls that fail, and two other team shapes, a swarm and a group chat. Last, Aegis answers other teams' agents, and every report goes out through one way out.

Every model in this lab is scripted, so your output matches the book. Run the cells in order.
"""

STEP_MD = {
    '9.1': '## Step 9.1: Policy, then rules\n\n`data/mailbox.csv` holds 40 messages, each labeled with the route a person chose. Structured inputs route by rules, and the first rule that matches wins. Policy runs before the rules, so an alert on an admin account goes to a person whatever the rules say (Listing 9.1).',
    '9.2': "## Step 9.2: Route by meaning\n\nThe shared mailbox has no structure for rules to read. `route_scores()` compares a message's embedding with labeled examples for each route, using Chapter 6's embedder. `route_by_model()` routes only when the top score clears a threshold and beats the second by a margin (Listing 9.2). Without Ollama the lab uses Chapter 6's hashing embedder, so scores are lower than nomic-embed-text's.",
    '9.3': '## Step 9.3: Set the thresholds from labeled data\n\nHalf the labeled free-text messages tune the threshold and margin, and the other half check the choice. The lab picks the pair that routes the most messages with no misroutes, and the strictest pair among ties (Listing 9.3).',
    '9.4': "## Step 9.4: The routing ladder\n\n`route()` runs policy, then rules, then the model, and logs every decision with its reason and scores. A message the router can't place goes to a person, which counts as safe, not as an error (Listing 9.4).",
    '9.5': "## Step 9.5: The containment contract\n\nR16 says Remediation acts only on entities in the blast radius, each with evidence. `validate_containment` is that rule in code (Listing 9.5). It refuses protected entities, entities outside the radius, entities that are only suspected, actions that don't fit the target, and evidence nobody collected.",
    '9.6a': "## Step 9.6: Remediation proposes, code checks\n\nRemediation's instructions are pinned like Triage's and Investigation's, and R16 now names a real control. The scripted model proposes a plan. A second scripted model overreaches by revoking a suspected account, is refused with the reason, and repairs its plan once (Listing 9.6).",
    '9.6b': '**Try to break the contract.** Each line below changes the accepted plan in one way that should be refused. Every one is.',
    '9.7': "## Step 9.7: Put the write tools behind an MCP server\n\nThe containment tools live on an MCP server, not in Aegis. The server reads the caller's role on every request. Remediation may see the write tools but may not call them. Only the executor may. Aegis also pins a hash of the tool list, so a changed tool is caught before it's used (Listing 9.7).",
    '9.8': "## Step 9.8: Hand a reset to the identity team over A2A\n\nPassword resets belong to the identity team, which runs its own agent. Aegis reads that agent's card, checks it against the reviewed copy, sends a task, and checks the returned record against a contract. The identity team's own policy rejects the request for an admin account (Listing 9.8).",
    '9.9': "## Step 9.9: Discovery finds change\n\nAegis asks the MCP server what it offers and compares each tool with the reviewed copy. Version 1.1 adds a tool and rewrites `block_ip`'s description with an instruction for the model. For agents, Aegis looks a skill up in its registry of reviewed agents and checks the card against the pinned copy (Listing 9.9).",
    '9.10': "## Step 9.10: Execute once, with a record\n\nCode carries out approved actions, never a model. Each action gets an idempotency key, so running the same plan twice reports the first result instead of acting again. One failure is recorded and doesn't hide the others (Listing 9.10).",
    '9.11a': "## Step 9.11: What each audience may see, and what Reporting writes\n\nEvery fact a report may use becomes a record with an ID. `audience_view()` builds each audience's records before any model sees them. The CISO gets counts, the identity team gets only the resets it carried out, and the auditor gets approvals, rejections, and executions (Listing 9.11).",
    '9.11b': "**The Reporting agent writes, code checks.** Reporting is the fourth agent. Its instructions are pinned, and R19 names `check_report()`, which checks every claim for real citations, identifiers the audience may see, and numbers its records support (Listing 9.12). A scripted model that names accounts in the CISO's summary is refused and repairs once.",
    '9.12': "## Step 9.12: The team of four, with a person in the loop\n\nThe team's state has two parts. Incident state is what Aegis knows: the alert, which is never overwritten, evidence that is only added, findings merged by entity, and every version of the plan. Workflow state is where the work stands: a record for each task and one workflow status. The supervisor graph runs Triage, Investigation, scoping, and Remediation, pauses for an analyst, executes what was approved, and ends with Reporting. A harness wraps every agent. It gives the agent a view of only the fields it may read, keeps only the fields it may propose, records the task as completed, marks the next task ready, and sets the workflow status, which no agent may write. It calls `interrupt` once per node run, as in Chapter 7 (Listing 9.13).",
    '9.13a': "## Step 9.13: Reject one action, approve the smaller plan, then report\n\nAn automated approver is refused. The analyst rejects the IP block, Remediation proposes a smaller plan, and the analyst approves it. The same plan run again does nothing twice, and Reporting writes the CISO's and the auditor's reports from what actually happened (Listing 9.14).",
    '9.13b': "**Ask when the router can't tell.** When the router is unsure and the sender is someone Aegis may ask, it asks one closed question with the top two routes as the choices, using `interrupt()` as in Chapter 7 (Listing 9.15).",
    '9.14': "## Step 9.14: Retry, fall back, then a person\n\nLangGraph's `RetryPolicy` retries a node only on transient errors. `call_model()` falls back to a second model when the first is down, and checks its output with the same contract. Invalid output is never retried (Listing 9.16).",
    '9.15a': "## Step 9.15: Who goes next without a supervisor: a swarm and a group chat\n\nIn a swarm there's no supervisor. Each agent decides who goes next with `Command(goto=...)`. Investigation hands IP addresses to a threat-intelligence agent, which hands back any new accounts it finds. Without a limit, the walk wanders past the blast radius. The hop limit and the visited list keep it finite (Listing 9.17).",
    '9.15b': "**A group chat reviews the plan.** Three reviewers take turns on one plan. Remediation states it, a critic looks for an action that's too broad, and a policy checker looks for protected entities and change freezes. A manager picks the speakers, stops after three turns, and validates the result like any other plan (Listing 9.18).",
    '9.16a': "## Step 9.16: One way in, one way out\n\n**Aegis answers other agents.** Aegis publishes its own Agent Card with one skill, `incident-report`. The identity team's agent asks about the reset it carried out, then about an account it never touched, and an unregistered agent asks too. The same router and the same disclosure boundary decide what each gets (Listing 9.19).",
    '9.16b': "**Every request through one router.** The router sits at START, each route is a node, and each report goes out through its audience's channels, falling back to the next and then to an analyst (Listing 9.20).",
    'Check': "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

INSTALL = '%pip install -q "mcp==2.3.0" "a2a-sdk[http-server]==1.4.0"'

src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO), code(INSTALL)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+[a-z]?)", head).group(1)
    cells += [md(STEP_MD[key]), code(block.rstrip())]
if CONSOLE.exists():
    parts = CONSOLE.read_text(encoding="utf-8").split("\n# ===== ")
    for part in parts:
        kind, _, body = part.partition("\n")
        kind = kind.replace("# ===== ", "").strip()
        cells.append(md(body) if kind == "markdown" else code(body))

nb = json.loads(NB.read_text(encoding="utf-8"))
start = next((i for i, c in enumerate(nb["cells"]) if c["cell_type"] == "markdown"
              and "".join(c["source"]).startswith("# Chapter 9")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!9\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 9: {len(cells)} cells written to {NB.name}")
