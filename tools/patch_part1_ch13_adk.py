"""Chapter 13 in notebooks/part1_one_agent.ipynb: Assembling Aegis on Google's ADK.

Replaces any earlier "# Chapter 13" section and keeps later chapters. Code comes from tools/ch13_cells.py,
split at each '# --- Step 13.x' marker; the console cells (Step 13.16) come from tools/ch13_console_cells.py.
"""
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "notebooks" / "part1_one_agent.ipynb"
SRC = ROOT / "tools" / "ch13_cells.py"
CONSOLE = ROOT / "tools" / "ch13_console_cells.py"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


INTRO = """
# Chapter 13: Assembling Aegis on Google's ADK

Twelve chapters built Aegis one piece at a time. This lab assembles all four agents on Google's Agent Development Kit (ADK). Each agent becomes an ADK agent running Gemma 4 through LiteLLM and Ollama, the team becomes an ADK graph workflow, Chapter 9's router runs on a live model behind the same validation, the analyst's approval becomes a node that pauses, and Chapter 10's controls become one plugin around every agent. Everything else carries over unchanged. That means the contracts, the tools and their argument binding, the approved instructions and skills, every check after every agent, the signed approvals, the execution path through MCP and A2A, the golden set and the gate, and Chapter 12's release machinery.

Unlike Chapters 8 to 12, this lab runs live models. Your numbers will differ from the book's, and from one run to the next. A Colab T4 runs every agent on gemma4:e4b; with 40 GB of GPU memory or more, Investigation and Remediation run on gemma4:31b. Steps 13.12 and 13.14 run 25 incidents through live models, which can take half an hour or more on a T4. Run the cells in order.
"""

INSTALL = '%pip install -q "google-adk[a2a]==2.16.0" "litellm==1.105.7" pycryptodome pyyaml'

STEP_MD = {
    "13.1": "## Step 13.1: Connect ADK to Gemma\n\nEvery agent reaches Gemma 4 the same way, through LiteLLM's ollama_chat provider, and a run config caps model calls per invocation (Listing 13.1).",
    "13.2": "## Step 13.2: Tools whose arguments come from code\n\nChapter 5's execute_tool becomes an ADK tool. The model chooses the tool; code supplies the arguments from the alert, and a callback refuses anything else (Listing 13.2).",
    "13.3": "## Step 13.3: Approved instructions and a skill loaded on request\n\nAn instruction provider serves the reviewed prompt only while its hash is approved. ADK's SkillToolset loads Chapter 3's approved skill only when Triage asks for it (Listing 13.3).",
    "13.4": "## Step 13.4: Triage as an ADK agent, checked by code\n\nTriage is an LlmAgent with tools and an output schema. A dynamic node runs it, checks its decision with Chapter 3 to 7's validate_final, allows one repair, and records the stage (Listing 13.4).",
    "13.4b": "## Step 13.4b: Chapter 9's router as an ADK agent\n\nChapter 9's router used a test double for its model. Here an ADK agent running Gemma reads each free-text alert in Chapter 11's routing golden set and answers in a schema that allows only the registered destinations or unknown. Rules still route labeled alerts without a model call, and the harness validates every answer with Chapter 9's validate(). Your misroute count will differ from run to run; the gate's routing criterion judges it (Listing 13.4b).",
    "13.5": "## Step 13.5: Investigation follows its plan, then decides\n\nChapter 7's plan runs its tool steps in code. Only then does the Investigation agent decide, with no tools (Listing 13.5).",
    "13.6": "## Step 13.6: Scope in parallel, then Remediation proposes\n\nChapter 8's workers check every entity in the blast radius as parallel nodes. Remediation proposes a plan, and validate_containment checks it (Listing 13.6).",
    "13.7": "## Step 13.7: An analyst approves with a signed token\n\nThe approval node pauses with RequestInput and accepts only a token bound to this exact plan (Listing 13.7).",
    "13.8": "## Step 13.8: Code executes, Reporting writes, code checks\n\nThe execute node calls Chapter 9's execute_plan, unchanged. Reporting writes one report per audience, and check_report holds any that crosses the disclosure boundary (Listing 13.8).",
    "13.9": "## Step 13.9: The team as an ADK workflow\n\nEdges and routes join the nodes into one graph, and sessions live in SQLite. ALT-1801 runs until it needs an analyst (Listing 13.9).",
    "13.10": "## Step 13.10: Answer the pause, even after a restart\n\nA bot's reply is refused, the analyst rejects the IP block, Remediation proposes a smaller plan, the process restarts, and the approval still finishes the incident (Listing 13.10).",
    "13.11": "## Step 13.11: Chapter 10's controls as one plugin\n\nAegisGuard runs around every agent. It audits each tool call, screens each tool result, and meters each model call with the token counts Ollama reports (Listing 13.11).",
    "13.12": "## Step 13.12: The golden set through ADK\n\nChapter 11's golden set and release gate judge the ADK build, and the lab records how the live system behaves: time, model calls, repairs, and handoffs (Listing 13.12).",
    "13.13": "## Step 13.13: One trace per incident\n\nADK writes OpenTelemetry spans itself. A trace ID derived from the incident ID keeps every invocation of one incident in one trace (Listing 13.13).",
    "13.14": "## Step 13.14: Ship the ADK build as a release\n\nWhat carried over and what ADK replaced, then r13.0 under Chapter 12's release policy, with a shadow run against r12.4 (Listing 13.14).",
    "13.15": "## Step 13.15: Serve it with ADK's API server\n\nADK's own FastAPI server runs the same app, and Chapter 12's deploy files are updated for it and checked again (Listing 13.15).",
    "Check": "## Check your work\n\nThese tests check what holds no matter what the model says. Some skip a check when a live model handed an incident to a person.",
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
              and "".join(c["source"]).startswith("# Chapter 13")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!13\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 13: {len(cells)} cells written to {NB.name}")
