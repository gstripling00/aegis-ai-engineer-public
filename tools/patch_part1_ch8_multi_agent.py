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

Investigation can tell you that userid123 was compromised. It can't tell you what else the attacker touched, and it shouldn't be the agent that ends sessions or blocks addresses. This lab adds the last two Aegis agents, Remediation and Reporting, and the machinery a team of agents needs. A graph layer finds the blast radius. Workers check every entity in it at once and write to shared state through reducers. Remediation proposes a containment plan that code checks before an analyst sees it. Approved actions run through an MCP server, and a password reset goes to the identity team's own agent over A2A. Reporting then writes one report per audience behind a disclosure boundary that code checks, and the team of four runs end to end. Last, two other team shapes, a swarm with a hop limit and a group chat with a turn limit.

Every model in this lab is scripted, so your output matches the book. Run the cells in order.
"""

STEP_MD = {
    "8.1": "## Step 8.1: Find the blast radius\n\nSign-ins become edges between users, IP addresses, and devices. A recursive SQL query walks them two hops out from the compromised account, inside a 30-day window, and never walks through the corporate VPN address, which 23 entities share. Listing 8.1 is the walk. Compare the size of the radius with and without the stop-list.",
    "8.2": "## Step 8.2: Design the working state, then check every entity at once\n\nBefore any agent runs in parallel, decide how each field of the working state may change. Three Investigation tasks write their findings in the same step. With no rule for combining the writes, LangGraph refuses them; with last-write-wins, two findings are silently lost; merged by task ID, all three are kept. The fan-out then starts one task per entity with `Send`, INV-001 to INV-009, and each task claims its entity on a blackboard and records the snapshot it was checked at. A join runs once, after every task has reported, validates each finding, and says whether the fan-in is complete. Last, one lookup times out once and is retried, and one fails twice: the join reports PARTIAL, and the unchecked account counts as suspected, not clear (Listing 8.3).",
    "8.3": "## Step 8.3: The containment contract\n\nR16 says Remediation acts only on entities in the blast radius, each with evidence. `validate_containment` is that rule in code (Listing 8.4). It refuses protected entities, entities outside the radius, entities that are only suspected, actions that don't fit the target, and evidence nobody collected.",
    "8.4": "## Step 8.4: Remediation proposes, code checks\n\nRemediation's instructions are pinned like Triage's and Investigation's, and R16 now names a real control. The scripted model proposes a plan. A second scripted model overreaches by revoking a suspected account, is refused with the reason, and repairs its plan once (Listing 8.5).",
    "8.5": "## Step 8.5: Try to break the contract\n\nEach line below changes the accepted plan in one way that should be refused. Every one is.",
    "8.6": "## Step 8.6: Put the write tools behind an MCP server\n\nThe containment tools live on an MCP server, not in Aegis. The server reads the caller's role on every request. Remediation may see the write tools but may not call them. Only the executor may. Aegis also pins a hash of the tool list, so a changed tool is caught before it's used (Listing 8.6).",
    "8.7": "## Step 8.7: Hand a reset to the identity team over A2A\n\nPassword resets belong to the identity team, which runs its own agent. Aegis reads that agent's card, checks it against the reviewed copy, sends a task, and checks the returned record against a contract. The identity team's own policy rejects the request for an admin account (Listing 8.7).",
    "8.8": "## Step 8.8: Execute once, with a record\n\nCode carries out approved actions, never a model. Each action gets an idempotency key, so running the same plan twice reports the first result instead of acting again. One failure is recorded and doesn't hide the others (Listing 8.8).",
    "8.9": "## Step 8.9: What each audience may see\n\nEvery fact a report may use becomes a record with an ID. `audience_view()` builds each audience's records before any model sees them. The CISO gets counts, the identity team gets only the resets it carried out, and the auditor gets approvals, rejections, and executions (Listing 8.9).",
    "8.10": "## Step 8.10: The Reporting agent writes, code checks\n\nReporting is the fourth agent. Its instructions are pinned, and R19 names `check_report()`, which checks every claim for real citations, identifiers the audience may see, and numbers its records support (Listing 8.10). A scripted model that names accounts in the CISO's summary is refused and repairs once.",
    "8.11": "## Step 8.11: The team of four, with a person in the loop\n\nThe team's state has two parts. Incident state is what Aegis knows: the alert, which is never overwritten, evidence that is only added, findings merged by entity, and every version of the plan. Workflow state is where the work stands: a record for each task and one workflow status. The supervisor graph runs Triage, Investigation, scoping, and Remediation, pauses for an analyst, executes what was approved, and ends with Reporting. A harness wraps every agent. It gives the agent a view of only the fields it may read, keeps only the fields it may propose, records the task as completed, marks the next task ready, and sets the workflow status, which no agent may write. It calls `interrupt` once per node run, as in Chapter 7 (Listing 8.11).",
    "8.12": "## Step 8.12: Reject one action, approve the smaller plan, then report\n\nAn automated approver is refused. The analyst rejects the IP block, Remediation proposes a smaller plan, and the analyst approves it. The same plan run again does nothing twice, and Reporting writes the CISO's and the auditor's reports from what actually happened (Listing 8.12).",
    "8.13": "## Step 8.13: A swarm hands off\n\nIn a swarm there's no supervisor. Each agent decides who goes next with `Command(goto=...)`. Investigation hands IP addresses to a threat-intelligence agent, which hands back any new accounts it finds. Without a limit, the walk wanders past the blast radius. The hop limit and the visited list keep it finite (Listing 8.13).",
    "8.14": "## Step 8.14: A group chat reviews the plan\n\nThree reviewers take turns on one plan. Remediation states it, a critic looks for an action that's too broad, and a policy checker looks for protected entities and change freezes. A manager picks the speakers, stops after three turns, and validates the result like any other plan (Listing 8.14).",
    "8.15a": "## Step 8.15: Each new agent's team brings its own documents\n\nRemediation and Reporting read documents that other teams own. IT operations keeps vendor runbooks as PDFs and runs LlamaIndex. Legal and compliance keeps notification rules as Word files and runs LangChain. Each team's document system supplies the metadata in a manifest. Whatever framework reads a file, Aegis's gate checks the metadata contract, screens every section for instructions, and redacts contact details before anything reaches the shared index (Listing 8.15). One vendor runbook has an instruction planted on its last page.",
    "8.15b": "IT operations' runbooks go through a LlamaIndex `IngestionPipeline`. It reads each PDF page by page and splits the pages, and its document store skips pages it has already seen, so a second sync embeds nothing. When the vendor ships the next edition of the firewall runbook, only that runbook is indexed, and the old edition is retired (Listing 8.16).",
    "8.15c": "Compliance's rules go through LangChain's indexing API. `AegisIndex` is LangChain's view of Aegis's index: the framework decides what to add and what to delete, and the class writes to the same table, with the same readers. A record manager remembers what it wrote, so when legal retires the customer-notice rule, `cleanup=\"full\"` deletes it on the next sync (Listing 8.17). The API hashes with SHA-1 unless you ask for something stronger, so the call sets `key_encoder=\"sha256\"`.",
    "8.15d": "Each agent searches the same index with its own reader name. Remediation finds the vendor runbook and Investigation never does; Reporting finds the 72-hour rule and Remediation never does. The planted instruction is nowhere in the index.",
    "Check": "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

INSTALL = '%pip install -q "mcp==2.3.0" "a2a-sdk[http-server]==1.4.0"'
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


UI_MD = """
## Step 8.16: Open the analyst console

The console is a small web application, like Chapter 7's, and it runs as two programs. **The API** (`aegis8_api.py`, FastAPI) loads Aegis as it stands at the end of this chapter and runs the team graph for ALT-1801. **The console** (`aegis8_ui.py`, Streamlit) holds no rules. It shows what the API sends and sends back what the analyst clicks. Both run here in Colab, and you open the console in its own browser tab.
"""
UI_CODE = r"""
# --- Step 8.16a: get the console files and start both programs ---
import json, os, shutil, subprocess, sys, time, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
CONSOLE_FILES = ["aegis8_api.py", "aegis8_ui.py", "aegis8_runtime.py", "aegis8_runtime.sha256"]
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore",
                "fastapi", "uvicorn", "streamlit", "requests", *TEAM_PACKAGES], check=True)   # TEAM_PACKAGES: Step 8.15

CONSOLE_DIR = Path("aegis_console").resolve()
for proc in globals().get("CONSOLE_SERVERS", []):   # rerun-safe: stop the copies this cell started before
    proc.terminate()
    proc.wait(timeout=10)
CONSOLE_SERVERS = []
shutil.rmtree(CONSOLE_DIR, ignore_errors=True)
CONSOLE_DIR.mkdir()
clone = next((p for p in (Path("Chapter Lab Notebooks/ui8"), Path("ui8")) if (p / "aegis8_api.py").exists()), None)
for name in CONSOLE_FILES:
    if clone:
        shutil.copy(clone / name, CONSOLE_DIR / name)
    else:
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui8/' + name)}"
        with urllib.request.urlopen(url, timeout=30) as response:
            (CONSOLE_DIR / name).write_bytes(response.read())

def answering(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            return response.read()
    except OSError:
        return None

try:                                              # Colab: the console's own https address
    from google.colab import output
    CONSOLE_URL, CONSOLE_HOST = output.eval_js("google.colab.kernel.proxyPort(8511)"), "0.0.0.0"
except ImportError:
    CONSOLE_URL, CONSOLE_HOST = "http://localhost:8511", "localhost"
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(CONSOLE_URL))
(CONSOLE_DIR / ".streamlit").mkdir(exist_ok=True)
(CONSOLE_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\nenableCORS = true\nenableXsrfProtection = true\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\n\n[browser]\ngatherUsageStats = false\n")

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "aegis8_api:app", "--host", "127.0.0.1", "--port", "8010"],
                       cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "api.log", "w"), stderr=subprocess.STDOUT)
CONSOLE_SERVERS.append(api)
print("Starting the API. It loads Aegis, which takes about twenty seconds.")
health = {}
for _ in range(120):
    body = answering("http://127.0.0.1:8010/health")
    health = json.loads(body) if body else {}
    if health.get("ready") or health.get("error") or api.poll() is not None:
        break
    time.sleep(1)
if not health.get("ready"):
    raise RuntimeError(f"The API didn't load Aegis ({health.get('error') or 'it stopped'}). Read {CONSOLE_DIR / 'api.log'}.")
ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis8_ui.py", "--server.port", "8511",
                       "--server.address", CONSOLE_HOST, "--server.headless", "true"],
                      cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
CONSOLE_SERVERS.append(ui)
for _ in range(30):
    if answering("http://127.0.0.1:8511/_stcore/health") or ui.poll() is not None:
        break
    time.sleep(1)
print("The API and the console are running. Run the next cell to open the console.")
"""
OPEN_CODE = r"""
# --- Step 8.16b: open the console in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{CONSOLE_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open the Aegis analyst console in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", CONSOLE_URL)
"""
TRY_MD = """
### Try it

1. Choose **Start ALT-1801 from the beginning** in the sidebar. The team runs until it needs you, and the map under **Where the run is** stops at *Analyst approval*. The plan has three actions, each with the evidence it cites and the system that would carry it out.
2. Switch **Signed in as** to the automation bot and choose **Approve this plan**. The team graph refuses the answer and keeps waiting. The API sets who answered from your credentials, so the bot can't claim to be an analyst.
3. Switch back to the analyst. Clear the box beside **Block IP** and send the rejection. Remediation proposes plan v2 without the block, and the map loops back through *Remediation* to *Analyst approval*.
4. Approve plan v2. **What ran** shows the sessions revoked through the MCP server and the reset completed by the identity team's agent over A2A. **Systems after containment** shows userid123's sessions ended and the firewall block list still empty.
5. Open **Team review** and **Swarm**. Run the review on the current plan, then slide the hop limit and watch where the swarm stops.
6. Open **Team documents**. The vendor runbook with the planted instruction is held by the gate, and nothing from it is in the index. Choose **Sync IT operations again** and **Sync compliance again**: each framework reports that nothing changed, so nothing is embedded twice. Then search as **remediation** and as **investigation** with the same question. Only Remediation gets the vendor runbook, because the index's reader filter decides, not the console.
"""

src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO), code(INSTALL), code(CHECKPOINT)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+[a-z]?)", head).group(1)
    cells += [md(STEP_MD[key]), code(block.rstrip())]
cells += [md(UI_MD), code(UI_CODE), code(OPEN_CODE), md(TRY_MD)]

nb = json.loads(NB.read_text(encoding="utf-8"))
start = next((i for i, c in enumerate(nb["cells"]) if c["cell_type"] == "markdown"
              and "".join(c["source"]).startswith("# Chapter 8")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!8\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]          # later chapters stay
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 8: {len(cells)} cells written to {NB.name}")
