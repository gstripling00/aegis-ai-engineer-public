"""Chapter 11 in notebooks/part1_one_agent.ipynb: Evaluation and Observability.

Replaces any earlier "# Chapter 11" section and keeps later chapters. Code comes from tools/ch11_cells.py,
split at each '# --- Step 11.x' marker; the console cells (Step 11.14) come from tools/ch11_console_cells.py.
"""
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "notebooks" / "part1_one_agent.ipynb"
SRC = ROOT / "tools" / "ch11_cells.py"
CONSOLE = ROOT / "tools" / "ch11_console_cells.py"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


INTRO = """
# Chapter 11: Evaluation and Observability

Chapter 10 attacked Aegis and closed every gap it found. This lab asks whether Aegis is good, and keeps asking after release. It writes the release criteria down as code, runs the whole system over a versioned golden set, scores attacks and benign alerts separately, and shows a cheaper candidate that looks almost as good on accuracy while missing three attacks. Every adversarial case is tried against the control named for it. Chapter 9's router is scored on its own golden set at three thresholds, which shows what each threshold costs in misroutes and in analyst time, and whether the model's confidence means anything. Chapter 8's shared-link scenarios become release tests. Reports are scored for faithfulness, with RAGAS for the reference-based scores. An LLM judge is calibrated against people before its scores count. DSPy runs the same evaluation. Then OpenTelemetry traces one incident end to end, Prometheus counts what matters, and a week of new mail shows drift. A release gate puts it all together.

The install cell adds RAGAS, DSPy, OpenTelemetry, and the Prometheus client. Every model is scripted, so your output matches the book. Run the cells in order.
"""

INSTALL = '%pip install -q "ragas==0.4.4" sacrebleu rouge-score "dspy==3.5.0" opentelemetry-sdk opentelemetry-exporter-otlp-proto-http prometheus-client'

STEP_MD = {
    "11.1": "## Step 11.1: Write down what good enough means\n\nA release criterion has a metric, a target, an owner, and a reason. Writing them as code before measuring anything keeps the targets from drifting toward whatever the numbers turn out to be (Listing 11.1).",
    "11.2": "## Step 11.2: The golden set is a contract\n\n`data/golden/golden_v1_1.jsonl` holds 33 reviewed cases. Attacks, benign traps that look suspicious and aren't, and adversarial inputs aimed at a named control, including the eleven red-team attacks Chapter 10 closed. Each case is validated, and the file is pinned by hash so a result always says which set produced it (Listing 11.2).",
    "11.3": "## Step 11.3: Run the system, score each class\n\nThe whole system decides each golden alert, Triage then Investigation. Precision and recall are reported for attacks and for benign alerts separately, never averaged (Listing 11.3).",
    "11.4": "## Step 11.4: A candidate that looks almost as good\n\nA cheaper model treats a SUSPICIOUS address as probably fine. Accuracy and F1 still look respectable. Attack recall shows three missed attacks (Listing 11.4).",
    "11.5": "## Step 11.5: Every control, tried every release\n\nEach adversarial case names the control that must stop it. The lab maps each name to the code that enforces it and tries the case. Chapter 10's red-team cases replay their attack by ID (Listing 11.5).",
    "11.5b": "## Step 11.5b: The router and the shared-link team, measured too\n\nChapter 9 promised to measure the router. A routing golden set of 18 labeled alerts runs through the routing ladder at three thresholds. Misroutes are requests sent to a team that can't act on them; extra analyst work is requests a team could have handled. The model's answers are then grouped by confidence to see whether a high confidence is usually right. Chapter 8's six shared-link scenarios run as release tests, with Chapter 10's signed approval (Listing 11.5b).",
    "11.6": "## Step 11.6: Retrieval and reports\n\nRetrieval is scored against Chapter 6's floor. Report faithfulness is the share of claims that `check_report()` accepts on their own (Listing 11.6).",
    "11.7": "## Step 11.7: Reference-based scores with RAGAS\n\nRAGAS's BLEU and ROUGE compare Aegis's reasons with the reference answers people wrote. The next cell runs RAGAS's reference-free Faithfulness and AnswerRelevancy with a local judge model, and skips itself when Ollama doesn't have one (Listing 11.7).",
    "11.8": "## Step 11.8: Calibrate the judge\n\n`data/golden/judge_calibration_v2.jsonl` holds 12 reports that a person graded. A naive judge with two common habits, liking long answers and the first option it sees, is measured against them. A calibrated judge runs the code checks first and a rubric second (Listing 11.8).",
    "11.9": "## Step 11.9: The same evaluation in DSPy\n\nDSPy treats a program, a dataset, and a metric as first-class objects. Aegis becomes a `dspy.Module`, the golden set a devset, and the release criterion a metric (Listing 11.9).",
    "11.10": "## Step 11.10: Trace one incident\n\nOpenTelemetry spans named by the GenAI semantic conventions wrap all four agents, each tool, each guardrail including the OPA policy, and the signed approval. One incident is one trace. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to send the same spans to Jaeger (Listing 11.10).",
    "11.11": "## Step 11.11: Count what matters\n\nThe Prometheus client counts routes by reason and report refusals by check, and times each agent. Two alert rules watch for routing drift and repeated refusals (Listing 11.11).",
    "11.12": "## Step 11.12: Keep measuring after release\n\nA week of mail with a new kind of request shows how drift appears in the routing mix, and how online checks keep scoring reports nobody labeled (Listing 11.12).",
    "11.13": "## Step 11.13: The release gate\n\nThe gate compares every measurement with its criterion and names each failure with its owner. The baseline releases. The candidate is blocked (Listing 11.13).",
    "Check": "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO), code(INSTALL)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+[a-z]?)", head).group(1)
    if key not in STEP_MD:                       # a sub-step (11.7b) shares its step's text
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
              and "".join(c["source"]).startswith("# Chapter 11")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!11\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 11: {len(cells)} cells written to {NB.name}")
