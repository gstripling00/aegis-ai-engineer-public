"""Chapter 8 in notebooks/part1_one_agent.ipynb: Engineering Multi-Agent Systems.

Replaces any earlier "# Chapter 8" section. Code comes from tools/ch08_cells.py, split at each
'# --- Step 8.x' marker, so the notebook and the tested module never drift apart.
"""
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "notebooks" / "part1_one_agent.ipynb"
SRC = ROOT / "tools" / "ch08_cells.py"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


INTRO = """
# Chapter 8: Engineering Multi-Agent Systems

Investigation can tell you that userid123 was compromised. It can't tell you what else the attacker touched. This lab builds the machinery a team of agents needs to share that work. A graph layer finds the blast radius. Workers check every entity in it at once and write to shared working state through reducers, each under its own task ID, and a join validates every finding before anyone acts on it. Last, the teams behind the next two agents, Remediation and Reporting, send in their own documents, and Aegis's gate decides what may enter the shared index. Chapter 9 adds those two agents and runs the team of four.

Every model in this lab is scripted, so your output matches the book. Run the cells in order.
"""

STEP_MD = {
    "8.1": '## Step 8.1: Find the blast radius\n\nSign-ins become edges between users, IP addresses, and devices. A recursive SQL query walks them two hops out from the compromised account, inside a 30-day window, and never walks through the corporate VPN address, which 23 entities share. Listing 8.1 is the walk. Compare the size of the radius with and without the stop-list.',
    "8.2": '## Step 8.2: Design the working state, then check every entity at once\n\nBefore any agent runs in parallel, decide how each field of the working state may change. Three Investigation tasks write their findings in the same step. With no rule for combining the writes, LangGraph refuses them; with last-write-wins, two findings are silently lost; merged by task ID, all three are kept. The fan-out then starts one task per entity with `Send`, INV-001 to INV-009, and each task claims its entity on a blackboard and records the snapshot it was checked at. A join runs once, after every task has reported, validates each finding, and says whether the fan-in is complete. Last, one lookup times out once and is retried, and one fails twice: the join reports PARTIAL, and the unchecked account counts as suspected, not clear (Listing 8.3).',
    "8.3a": "## Step 8.3: The next agents' teams bring their own documents\n\nRemediation and Reporting, the agents Chapter 9 adds, read documents that other teams own. IT operations keeps vendor runbooks as PDFs and runs LlamaIndex. Legal and compliance keeps notification rules as Word files and runs LangChain. Each team's document system supplies the metadata in a manifest. Whatever framework reads a file, Aegis's gate checks the metadata contract, screens every section for instructions, and redacts contact details before anything reaches the shared index (Listing 8.4). One vendor runbook has an instruction planted on its last page.",
    "8.3b": "IT operations' runbooks go through a LlamaIndex `IngestionPipeline`. It reads each PDF page by page and splits the pages, and its document store skips pages it has already seen, so a second sync embeds nothing. When the vendor ships the next edition of the firewall runbook, only that runbook is indexed, and the old edition is retired (Listing 8.5).",
    "8.3c": 'Compliance\'s rules go through LangChain\'s indexing API. `AegisIndex` is LangChain\'s view of Aegis\'s index: the framework decides what to add and what to delete, and the class writes to the same table, with the same readers. A record manager remembers what it wrote, so when legal retires the customer-notice rule, `cleanup="full"` deletes it on the next sync (Listing 8.6). The API hashes with SHA-1 unless you ask for something stronger, so the call sets `key_encoder="sha256"`.',
    "8.3d": 'Each agent searches the same index with its own reader name. Remediation finds the vendor runbook and Investigation never does; Reporting finds the 72-hour rule and Remediation never does. The planted instruction is nowhere in the index.',
    "Check": "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

CHECKPOINT = '''# --- Checkpoint: Chapter 8 builds on Chapter 7 ---
import json, hashlib, sqlite3
from pathlib import Path
from typing import Literal, TypedDict
from pydantic import Field, ValidationError
from langgraph.graph import StateGraph, START, END
from langgraph.types import interrupt, Command

REQUIRED = ["Contract", "Alert", "Observation", "State", "run_triage", "run_plan", "PLAN", "local_model",
            "INVESTIGATION_INSTRUCTIONS", "INVESTIGATION_TOOLS", "load_incident", "outcome_of", "fetch_csv",
            "search_auth_logs", "load_instructions", "approved", "APPROVED_INSTRUCTIONS", "HARNESS_CONTROLS",
            "check_rules_for", "graph_db", "SqliteSaver", "LAB_DB", "DB", "reader", "when"]
missing = [name for name in REQUIRED if name not in globals()]
if missing:
    raise RuntimeError(f"Run the catch-up cell first. Missing: {missing}")
print("Chapter 7 is in place.")'''


src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO), code(CHECKPOINT)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+[a-z]?)", head).group(1)
    cells += [md(STEP_MD[key]), code(block.rstrip())]

nb = json.loads(NB.read_text(encoding="utf-8"))
start = next((i for i, c in enumerate(nb["cells"]) if c["cell_type"] == "markdown"
              and "".join(c["source"]).startswith("# Chapter 8")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!8\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]          # later chapters stay
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 8: {len(cells)} cells written to {NB.name}")
