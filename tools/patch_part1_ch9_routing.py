"""Chapter 9 in notebooks/part1_one_agent.ipynb: Routing and Coordination.

Replaces any earlier "# Chapter 9" section and keeps later chapters. Code comes from tools/ch09_cells.py,
split at each '# --- Step 9.x' marker; the console cells (Step 9.10) come from tools/ch09_console_cells.py.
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
# Chapter 9: Routing and Coordination

Aegis has a team, but only one way in, an alert handed to Triage, and no way to tell anyone outside the SOC what happened. Real work arrives as detection alerts, help-desk forms, analysts asking for a report, and free text in a shared mailbox. This lab puts a router in front of the team. Policy runs first, then rules, then routing by meaning with a confidence and a margin set from labeled data, then a person. Calls that fail are retried or fall back. Chapter 8's Reporting agent now answers requests that arrive by any route, and the channel a request came from decides its audience. Discovery notices when tools and agents change, and Aegis answers other teams' agents over A2A.

Every model in this lab is scripted, so your output matches the book. Run the cells in order.
"""

STEP_MD = {
    "9.1": "## Step 9.1: Policy, then rules\n\n`data/mailbox.csv` holds 40 messages, each labeled with the route a person chose. Structured inputs route by rules, and the first rule that matches wins. Policy runs before the rules, so an alert on an admin account goes to a person whatever the rules say (Listing 9.1).",
    "9.2": "## Step 9.2: Route by meaning\n\nThe shared mailbox has no structure for rules to read. `route_scores()` compares a message's embedding with labeled examples for each route, using Chapter 6's embedder. `route_by_model()` routes only when the top score clears a threshold and beats the second by a margin (Listing 9.2). Without Ollama the lab uses Chapter 6's hashing embedder, so scores are lower than nomic-embed-text's.",
    "9.3": "## Step 9.3: Set the thresholds from labeled data\n\nHalf the labeled free-text messages tune the threshold and margin, and the other half check the choice. The lab picks the pair that routes the most messages with no misroutes, and the strictest pair among ties (Listing 9.3).",
    "9.4": "## Step 9.4: The routing ladder\n\n`route()` runs policy, then rules, then the model, and logs every decision with its reason and scores. A message the router can't place goes to a person, which counts as safe, not as an error (Listing 9.4).",
    "9.5": "## Step 9.5: Retry, fall back, then a person\n\nLangGraph's `RetryPolicy` retries a node only on transient errors. `call_model()` falls back to a second model when the first is down, and checks its output with the same contract. Invalid output is never retried (Listing 9.5).",
    "9.6": "## Step 9.6: Ask when the router can't tell\n\nWhen the router is unsure and the sender is someone Aegis may ask, it asks one closed question with the top two routes as the choices, using `interrupt()` as in Chapter 7 (Listing 9.6).",
    "9.7": "## Step 9.7: Discovery finds change\n\nAegis asks the MCP server what it offers and compares each tool with the reviewed copy. Version 1.1 adds a tool and rewrites `block_ip`'s description with an instruction for the model. For agents, Aegis looks a skill up in its registry of reviewed agents and checks the card against the pinned copy (Listing 9.7).",
    "9.8": "## Step 9.8: Aegis answers other agents\n\nAegis publishes its own Agent Card with one skill, `incident-report`. The identity team's agent asks about the reset it carried out, then about an account it never touched, and an unregistered agent asks too. The same router and the same disclosure boundary decide what each gets (Listing 9.8).",
    "9.9": "## Step 9.9: One way in, one way out\n\nThe router sits at START, each route is a node, and each report goes out through its audience's channels, falling back to the next and then to an analyst (Listing 9.9).",
    "Check": "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+)", head).group(1)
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
