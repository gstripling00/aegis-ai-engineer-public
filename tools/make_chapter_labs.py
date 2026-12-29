#!/usr/bin/env python3
"""Split the Part I Workbench notebook into one self-contained lab per chapter.

Usage: python3 tools/make_chapter_labs.py [notebooks/part1_one_agent.ipynb] ["Chapter Lab Notebooks"]

Writes "Chapter Lab Notebooks/chNN_<slug>.ipynb" for Chapters 1 to 7, and start/chNN_start.py, plus a copy of the data and config files the labs fetch, for
Chapters 2 to 7. A start file holds the code cells of every earlier chapter, in order, so a
lab can rebuild Aegis as it stood at the end of the previous chapter without making a single
model call. Each lab pins its start file by SHA-256 and refuses to run a file that changed.

The Part I notebook stays the source of truth. Rerun this script after any make_lab_N.py
change, and commit the labs and start files together.
"""
import copy
import hashlib
import re
import shutil
import sys
import urllib.parse
from pathlib import Path

import nbformat as nbf

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb")
LAB_DIR = "Chapter Lab Notebooks"                  # the folder learners open; everything a lab needs is inside
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else LAB_DIR)
URL_DIR = urllib.parse.quote(LAB_DIR)               # "Chapter%20Lab%20Notebooks" in a raw GitHub URL

# The labs read their data and config from inside the folder, not from the repo root.
REWRITES = [
    ('{EVIDENCE_REF}/data")', '{EVIDENCE_REF}/' + URL_DIR + '/data")'),
    ('{EVIDENCE_REF}/config")', '{EVIDENCE_REF}/' + URL_DIR + '/config")'),
    ('{EVIDENCE_REF}:data/', '{EVIDENCE_REF}:' + LAB_DIR + '/data/'),
]
ASSETS = [  # repo files the labs fetch at run time (found by logging every request in an offline run)
    "data/ip_reputation.csv", "data/login_history.csv", "data/auth_events.csv", "data/users.csv",
    "data/golden/retrieval_v1.jsonl", "data/golden/golden_v1.jsonl", "data/golden/golden_v1_1.jsonl", "data/golden/routing_v1.jsonl", "data/golden/judge_calibration_v2.jsonl", "data/knowledge", "data/mailbox.csv", "data/route_examples.csv",
    "config/instructions/base.md", "config/instructions/triage.md", "config/instructions/investigation.md",
    "config/instructions/triage-5.0.0.md", "config/instructions/triage-5.1.0.md",
    "config/instructions/remediation.md", "config/instructions/reporting.md",
    "config/instructions/investigation-1.1.0.md", "config/instructions/investigation-1.1.1.md",
    "config/policies/containment.rego", "config/policies/containment_data.json", "config/policies/containment_test.rego",
    "config/skills/credential-attack-triage/SKILL.md",
    "config/skills/investigate-suspicious-login/SKILL.md",
    "config/skills/investigate-suspicious-login/SKILL-1.1.md",
]
applied = {old: 0 for old, _ in REWRITES}

def rewrite(text: str) -> str:
    for old, new in REWRITES:
        applied[old] += text.count(old)
        text = text.replace(old, new)
    return text
REPO_RAW = "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main"

CHAPTERS = {  # number: (title, file slug)
    1: ("Building an AI Agent from First Principles", "first_principles"),
    2: ("Connecting Agents to Data and Systems", "data_and_systems"),
    3: ("Engineering Agent Instructions Part I", "agent_instructions"),
    4: ("Engineering Agent Context", "agent_context"),
    5: ("Engineering Agent Memory", "agent_memory"),
    6: ("Agentic RAG with LangGraph", "agentic_rag_langgraph"),
    7: ("Engineering Agent Planning and Conversations", "planning_and_conversations"),
    8: ("Engineering LLM-Based Multi-Agent Systems", "multi_agent_systems"),
    9: ("Engineering Routing in Multi-Agent Systems", "coordinating_the_agent_team"),
    10: ("Security Governance and Enterprise Integration", "security_governance"),
    11: ("Evaluation and Observability", "evaluation_and_observability"),
    12: ("Deployment and Operations", "deployment_and_operations"),
    13: ("Assembling Aegis on Google's ADK", "assembling_aegis_adk"),
}
FRESH_DB_FROM = 6  # from Chapter 6 on, each lab rebuilds the incident store in its own file

# Chapters 8 and 9 now have self-contained labs (Chapter_8_The_Shared_Link.ipynb and
# Chapter_9_Routing_Alerts.ipynb), built from tools/ch08_shared_link.py and tools/ch09_routing.py. Their part1
# sections still feed the start files (the sign-in team, MCP, A2A, approvals), but no lab is written from them.
STANDALONE = {8, 9}
LAB_SOURCES = [  # (module name, source file, cells to keep): the shared-link team and the alert router
    ("shared_link", "tools/ch08_shared_link.py", ("step 8.1", "step 8.2")),
    ("alert_router", "tools/ch09_routing.py", ("step 9.1", "step 9.2")),
]
EXTRA_FROM = 10    # start files and consoles from Chapter 10 on load both as modules


def lab_module_code() -> str:
    """The code Chapters 8 and 9 teach, without its demo output, as two modules the later labs can use."""
    out = ["# --- New in Chapters 8 and 9: the shared-link team and the alert router ---",
           "# Each lab's code runs in its own module, so its names (graph, run, merge) don't collide with the",
           "# sign-in team's. Use them as shared_link.graph, shared_link.begin(), alert_router.run(), and so on.",
           "import types as _types",
           "def _lab_module(name, source):",
           "    module = _types.ModuleType(name)",
           "    exec(compile(source, name, \"exec\"), module.__dict__)",
           "    return module"]
    for name, path, keep in LAB_SOURCES:
        parts = re.split(r"^# %% ?(.*)$", Path(path).read_text(encoding="utf-8"), flags=re.M)
        body = "\n\n".join(parts[i + 1].strip("\n") for i in range(1, len(parts), 2) if parts[i].strip() in keep)
        kept, skip = [], False
        for line in body.splitlines():      # drop the cells' demo output: top-level prints and demo runs
            if skip:
                skip = line.startswith((" ", "\t")); 
                if skip: continue
            if line.startswith(("print(", "cfg, pending = begin()")):
                continue
            if line.startswith("for alert_id in (\"A41\""):
                skip = True; continue
            kept.append(line)
        source = "\n".join(kept).strip("\n")
        assert "\'\'\'" not in source
        out.append(f"{name} = _lab_module(\"{name}\", r\'\'\'\n{source}\n\'\'\')")
    return "\n".join(out)


UI_STEPS = ("# --- Step 7.10", "# --- Step 9.17", "# --- Step 10.13", "# --- Step 11.14", "# --- Step 12.13", "# --- Step 13.16")  # cells that start a web service; never part of a start file or runtime


def is_ui(cell) -> bool:
    return cell.cell_type == "code" and cell.source.startswith(UI_STEPS)


# Steps that belong to their own chapter's lab only. Later chapters' start files and consoles leave them
# out, so they don't need the step's packages (Step 8.3: LlamaIndex and LangChain).
# Step 8.3a (the gate) carries forward; 8.3b-d run the two frameworks and stay in Chapter 8. In their place,
# later chapters load what those steps left in the index (CARRY_FORWARD), so they need neither framework.
LAB_ONLY_STEPS = {8: ("# --- Step 8.3b", "# --- Step 8.3c", "# --- Step 8.3d")}
CARRY_FORWARD = {8: '''# --- Step 8.3, carried forward: the teams' documents as Chapter 8 left them ---
# Chapter 8's lab synced them with LlamaIndex and LangChain. Later labs load the result instead, so they need
# neither framework. Each row keeps its readers and status, and is embedded again with this lab's model.
team_rows = [json.loads(line) for line in fetch_bytes("knowledge/teams/ch08_index.jsonl").decode("utf-8").splitlines()
             if line.strip()]
chunks = [r for r in team_rows if r["kind"] == "chunk"]
with db:
    for r, vector in zip(chunks, embed([r["text"] for r in chunks], "search_document")):
        insert_chunk(db, r["chunk_id"], r["parent_id"], r["scope"], r["doc_id"], r["version"], r["status"], r["section"],
                     r["text"], r["readers"], r["content_hash"], vector, r["collection"])
    for r in team_rows:
        if r["kind"] == "quarantine":                  # still held: nothing from it is in the index
            db.execute("INSERT OR REPLACE INTO ingest_quarantine VALUES (?,?,?)", (r["key"], r["reason"], "ch08"))
TEAM_INGEST = {"runs": [], "carried_from": "Chapter 8"}
print(f"team documents: {len({r['parent_id'] for r in chunks})} sections from "
      f"{len({(r['doc_id'], r['version']) for r in chunks})} document versions; held: "
      f"{[r['key'] for r in team_rows if r['kind'] == 'quarantine']}")'''}


def is_lab_only(cell, upto: int) -> bool:
    """True for a lab-only step from a chapter before `upto`."""
    return cell.cell_type == "code" and any(cell.source.startswith(LAB_ONLY_STEPS[m]) for m in LAB_ONLY_STEPS if m < upto)


def code_before(upto: int, inclusive: bool = False) -> list[str]:
    """Code cell sources of the chapters before `upto` (or through it), without install cells, UI steps, or
    lab-only steps. A chapter's lab-only steps are replaced by its carry-forward cell."""
    out = []
    for m in order:
        if m > upto or (m == upto and not inclusive):
            continue
        carried = False
        for c in sections[m]:
            if c.cell_type != "code" or is_setup(c) or is_ui(c):
                continue
            if is_lab_only(c, upto):
                if not carried and m in CARRY_FORWARD:
                    out.append(CARRY_FORWARD[m]); carried = True
                continue
            out.append(c.source)
        if m == EXTRA_FROM - 1 and upto >= EXTRA_FROM:   # Chapters 8 and 9's own labs, right after Chapter 9
            out.append(lab_module_code())
    return out


def is_setup(cell) -> bool:
    """Install cells: shell commands and pip. They never go into a start file."""
    lines = [l.strip() for l in cell.source.splitlines() if l.strip() and not l.strip().startswith("#")]
    return any(l.startswith(("!", "%pip", "%%")) for l in lines)


nb = nbf.read(SRC, as_version=4)
starts = [i for i, c in enumerate(nb.cells) if c.cell_type == "markdown" and re.match(r"# Chapter \d+\b", c.source)]
bounds = {int(re.match(r"# Chapter (\d+)", nb.cells[i].source).group(1)): i for i in starts}
order = sorted(bounds)
sections = {n: nb.cells[bounds[n]: (bounds[order[k + 1]] if k + 1 < len(order) else len(nb.cells))]
            for k, n in enumerate(order)}

# Chapter 1's Step 0 starts Ollama and pulls Gemma; every lab needs it.
ch1 = sections[1]
setup_i = next(i for i, c in enumerate(ch1) if c.cell_type == "code" and is_setup(c))
SETUP_MD = nbf.v4.new_markdown_cell(
    "## Setup: Start Gemma (Colab)\n\nThis is Chapter 1's Step 0. It installs Ollama, starts it, and pulls "
    "`gemma4:e4b`. If this runtime already ran an earlier lab, the pull finishes in seconds. Running locally "
    "with Ollama already started? Skip this cell.")
SETUP_CODE = copy.deepcopy(ch1[setup_i])
SETUP_CODE.outputs, SETUP_CODE.execution_count = [], None

(OUT / "start").mkdir(parents=True, exist_ok=True)
written = []
for n, (title, slug) in CHAPTERS.items():
    cells = [copy.deepcopy(c) for c in sections[n]]
    for c in cells:
        if c.cell_type == "code":
            c.outputs, c.execution_count = [], None
            c.source = rewrite(c.source)
    head = cells[0].source.split("\n", 1)
    cells[0].source = f"# Chapter {n} Lab: {title}" + ("\n" + head[1] if len(head) > 1 else "")

    if n > 1:
        body = rewrite("\n\n".join(src.rstrip() for src in code_before(n)))

        start = (f'"""Aegis as it stands at the end of Chapter {n - 1}.\n\n'
                 f"Generated by tools/make_chapter_labs.py from {SRC.as_posix()}: the code cells of "
                 f"Chapters 1 to {n - 1}, in order, without install cells. Do not edit; rerun the generator.\n"
                 '"""\n\n' + body + "\n")
        start_path = OUT / "start" / f"ch{n:02d}_start.py"
        start_path.write_text(start, encoding="utf-8")
        digest = hashlib.sha256(start.encode("utf-8")).hexdigest()
        written.append(start_path)

        fresh_db = (f'\nos.environ["AEGIS_LAB_DB"] = "aegis_ch{n:02d}_lab.db"          # this lab\'s own store\n'
                    f'Path(os.environ["AEGIS_LAB_DB"]).unlink(missing_ok=True)       # start from a known state\n'
                    if n >= FRESH_DB_FROM else "")
        catch_md = nbf.v4.new_markdown_cell(
            f"## Catch up: Aegis at the end of Chapter {n - 1}\n\n"
            f"Each chapter's lab stands on its own. This cell rebuilds everything the earlier chapters built, "
            f"by running their code from `start/ch{n:02d}_start.py` in this folder. It makes no model calls, so it takes "
            f"seconds, and its output is hidden. Like the instruction files in Chapter 3, the start file is "
            f"pinned by its SHA-256 hash, and the cell refuses to run a file that changed."
            + (f"\n\nThis lab keeps its incident store in `aegis_ch{n:02d}_lab.db`, rebuilt from scratch each "
               f"time, so the Chapter {n - 1} lab's database is left alone." if fresh_db else ""))
        catch_code = nbf.v4.new_code_cell(
            f"# --- Catch up: Aegis at the end of Chapter {n - 1} ---\n"
            "import hashlib, os, urllib.parse, urllib.request\n"
            "from pathlib import Path\n"
            "from IPython.utils.capture import capture_output\n\n"
            f'START = "{LAB_DIR}/start/ch{n:02d}_start.py"\n'
            f'START_SHA256 = "{digest}"\n'
            f'REPO_URL = os.environ.get("AEGIS_REPO_URL", "{REPO_RAW}")\n\n'
            f"local = next((p for p in (Path(START), Path(START).relative_to(\"{LAB_DIR}\")) if p.exists()), None)\n"
            "if local:                                         # a clone of the repo\n"
            "    code = local.read_text(encoding=\"utf-8\")\n"
            "else:                                             # Colab: fetch it from the repo\n"
            "    url = f\"{REPO_URL}/{urllib.parse.quote(START)}\"          # the folder name has spaces\n"
            "    with urllib.request.urlopen(url, timeout=30) as response:\n"
            "        code = response.read().decode(\"utf-8\")\n"
            "if hashlib.sha256(code.encode(\"utf-8\")).hexdigest() != START_SHA256:\n"
            "    raise RuntimeError(f\"{START} does not match this lab. Use the notebook and start file from the same commit.\")\n"
            + fresh_db +
            "\nsaved = {k: os.environ.get(k) for k in (\"OLLAMA_HOST\", \"OLLAMA_URL\")}\n"
            "os.environ[\"OLLAMA_HOST\"] = os.environ[\"OLLAMA_URL\"] = \"http://127.0.0.1:9\"   # no model calls while catching up\n"
            "try:\n"
            "    with capture_output() as catch_up_log:\n"
            "        exec(compile(code, START, \"exec\"), globals())\n"
            "finally:\n"
            "    for k, v in saved.items():\n"
            "        if v is None:\n"
            "            os.environ.pop(k, None)\n"
            "        else:\n"
            "            os.environ[k] = v\n"
            "if \"OLLAMA_URL\" in globals():                     # point Chapter 5's adapter back at the real server\n"
            "    OLLAMA_URL = os.environ.get(\"OLLAMA_URL\", \"http://localhost:11434\")\n"
            "    if ollama_has(AEGIS_MODEL):\n"
            "        local_model = OllamaModel(AEGIS_MODEL)\n"
            f"print(f\"Caught up to the end of Chapter {n - 1}. Start file sha {{START_SHA256[:12]}}.\")")
        catch_code.metadata["cellView"] = "form"
        setup = copy.deepcopy(SETUP_CODE)
        # The start file leaves install cells out, so this lab's setup installs what earlier chapters added
        # (Chapter 6's LangGraph and sqlite-vec, for example). Chapter 1's packages are already in Step 0.
        last_install = n if n >= 13 else n - 1     # Chapter 13 installs ADK before the catch-up imports anything
        earlier = [l.strip() for m in order if 1 < m <= last_install for c in sections[m] if c.cell_type == "code"
                   and is_setup(c) for l in c.source.splitlines() if re.match(r"[%!]pip3? install", l.strip())]
        if earlier:
            setup.source = setup.source.rstrip() + "\n\n# packages earlier chapters installed, which the catch-up code needs\n" + \
                "\n".join(dict.fromkeys(earlier)) + "\n"
        cells = [cells[0], SETUP_MD, setup, catch_md, catch_code] + cells[1:]

    if n in STANDALONE:                 # their labs are written by hand; see STANDALONE above
        continue
    lab = nbf.v4.new_notebook()
    lab.metadata = copy.deepcopy(nb.metadata)
    lab.cells = cells
    nbf.validate(lab)
    path = OUT / f"ch{n:02d}_{slug}.ipynb"
    nbf.write(lab, path)
    written.append(path)

# The Chapter 7 UI service loads Aegis as it stands at the END of Chapter 7: every code cell of
# Chapters 1 to 7, except install cells and the UI step itself (it starts the service).
last = 7                             # the Chapter 7 UI stays a Chapter 7 app; Chapter 9 has its own
runtime_cells = [c for m in order if m <= last for c in sections[m]
                 if c.cell_type == "code" and not is_setup(c) and not is_ui(c)]
runtime = (f'"""Aegis as it stands at the end of Chapter {last}, for the Chapter {last} UI service (aegis_api.py).\n\n'
           f"Generated by tools/make_chapter_labs.py from {SRC.as_posix()}: the code cells of Chapters 1 to {last}, "
           "in order, without install cells or the UI step. Do not edit; rerun the generator.\n"
           '"""\n\n' + rewrite("\n\n".join(c.source.rstrip() for c in runtime_cells)) + "\n")
(OUT / "ui").mkdir(parents=True, exist_ok=True)
(OUT / "ui" / "aegis_runtime.py").write_text(runtime, encoding="utf-8")
(OUT / "ui" / "aegis_runtime.sha256").write_text(
    hashlib.sha256(runtime.encode("utf-8")).hexdigest() + "  aegis_runtime.py\n", encoding="utf-8")
written += [OUT / "ui" / "aegis_runtime.py", OUT / "ui" / "aegis_runtime.sha256"]

# Each later console loads Aegis as it stands at the end of its chapter, the same way.
for n in (9, 10, 11, 12):            # Chapter 8 has no console; Chapter 9's covers the team
    if n not in CHAPTERS:
        continue
    runtime_n = (f'"""Aegis as it stands at the end of Chapter {n}, for the Chapter {n} console (aegis{n}_api.py).\n\n'
                 f"Generated by tools/make_chapter_labs.py from {SRC.as_posix()}: the code cells of Chapters 1 to {n}, "
                 "in order, without install cells or UI steps. Do not edit; rerun the generator.\n"
                 '"""\n\n' + rewrite("\n\n".join(src.rstrip() for src in code_before(n, inclusive=True)))
                 + "\n")
    folder = OUT / f"ui{n}"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / f"aegis{n}_runtime.py").write_text(runtime_n, encoding="utf-8")
    (folder / f"aegis{n}_runtime.sha256").write_text(
        hashlib.sha256(runtime_n.encode("utf-8")).hexdigest() + f"  aegis{n}_runtime.py\n", encoding="utf-8")
    written += [folder / f"aegis{n}_runtime.py", folder / f"aegis{n}_runtime.sha256"]

assert all(applied.values()), f"a rewrite found nothing to change: {applied}"
for asset in ASSETS:                                 # copy the data and config the labs fetch
    src, dst = Path(asset), OUT / asset
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
    written.append(dst)

for p in written:
    print(p)
