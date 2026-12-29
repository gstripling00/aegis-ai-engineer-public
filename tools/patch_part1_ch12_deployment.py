"""Chapter 12 in notebooks/part1_one_agent.ipynb: Deployment and Operations.

Replaces any earlier "# Chapter 12" section and keeps later chapters. Code comes from tools/ch12_cells.py,
split at each '# --- Step 12.x' marker; the console cells (Step 12.13) come from tools/ch12_console_cells.py.
"""
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "notebooks" / "part1_one_agent.ipynb"
SRC = ROOT / "tools" / "ch12_cells.py"
CONSOLE = ROOT / "tools" / "ch12_console_cells.py"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


INTRO = """
# Chapter 12: Deployment and Operations

Chapter 11 measured Aegis before release and watched it after. This lab ships it. It pins everything that changes Aegis's behavior in one release manifest, writes the release policy as code, and runs each candidate through a pipeline of review, CI, and Chapter 11's gate. One candidate lowers Chapter 9's alert-routing threshold to save analyst time, and the gate blocks it because it sends alerts to teams that can't act on them. A candidate that passes is shadowed on live traffic, then rolled out in canary steps that roll back on their own. Paused runs finish on the release that started them, a paused shared-link approval from Chapter 8 survives a restart, checkpoints are encrypted and purged on schedule, error budgets and burn-rate alerts watch the service, and every incident has a price. A routing policy picks the cheapest model that still passes the gate. The last steps write the deploy files and open the release pipeline console.

Every model is scripted, so your output matches the book. Run the cells in order.
"""

INSTALL = '%pip install -q pycryptodome pyyaml'

STEP_MD = {
    "12.1": "## Step 12.1: Pin everything that changes behavior\n\nA release is more than code. The manifest pins every instruction file, skill, model, policy, the golden set, the routing thresholds, the tool and partner pins, and the state schema, and its digest names the release (Listing 12.1).",
    "12.2": "## Step 12.2: The release policy, as code\n\nEach kind of change names who approves it and which stages it must pass. A golden-set change ships alone (Listing 12.2).",
    "12.3": "## Step 12.3: The pipeline\n\nReview, pins, CI, then Chapter 11's release gate. The pipeline stops at the first failure. The gate measures routing at each release's own alert threshold, so a routing change is tested like any other (Listing 12.3).",
    "12.4": "## Step 12.4: Shadow the candidate\n\nThe candidate decides the same live alerts as stable, and nothing it decides is acted on (Listing 12.4).",
    "12.5": "## Step 12.5: Canary steps with automatic rollback\n\nThe candidate takes a growing share of new incidents, and an analysis after each step promotes it or rolls it back (Listing 12.5).",
    "12.6": "## Step 12.6: Durable, encrypted checkpoints\n\nLangGraph's EncryptedSerializer encrypts every checkpoint, strict deserialization accepts plain data only, and a run registry records which release started each run (Listing 12.6).",
    "12.7": "## Step 12.7: Retention\n\nEach kind of record has a schedule. Checkpoints of closed runs go first (Listing 12.7).",
    "12.8": "## Step 12.8: Runs that span a deploy\n\nNew incidents start on the new release. Paused runs finish on the release that started them, a paused shared-link approval from Chapter 8 survives a restart, and a release drains before it retires (Listing 12.8).",
    "12.9": "## Step 12.9: Service-level objectives and error budgets\n\nThree SLOs with owners, a quality floor that's never budgeted, and multiwindow burn-rate alerts over a simulated month (Listing 12.9).",
    "12.10": "## Step 12.10: What an incident costs\n\nTokens are metered on every call and priced from dated GPU prices and measured throughput. A per-incident budget stops a runaway run (Listing 12.10).",
    "12.11": "## Step 12.11: A routing policy picks the model\n\nFour policies for Investigation, measured on the golden set for recall, cost, and the gate, with DSPy's Evaluate as a second opinion (Listing 12.11).",
    "12.12": "## Step 12.12: Package it\n\nA Dockerfile, a Compose file with open-source services, and an Argo Rollouts canary, each checked against the manifest and the canary plan (Listing 12.12).",
    "Check": "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO), code(INSTALL)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+[a-z]?)", head).group(1)
    if key not in STEP_MD:                       # a sub-step (12.7b) shares its step's text
        cells.append(code(block.rstrip()))
        continue
    cells += [md(STEP_MD[key]), code(block.rstrip())]
if CONSOLE.exists():
    parts = CONSOLE.read_text(encoding="utf-8").split("\n# ===== ")
    for part in parts:
        kind, _, body = part.partition("\n")
        kind = kind.replace("# ===== ", "").strip()
        cells.append(md(body) if kind == "markdown" else code(body))

nb = json.loads(NB.read_text(encoding="utf-8"))
start = next((i for i, c in enumerate(nb["cells"]) if c["cell_type"] == "markdown"
              and "".join(c["source"]).startswith("# Chapter 12")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!12\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 12: {len(cells)} cells written to {NB.name}")
