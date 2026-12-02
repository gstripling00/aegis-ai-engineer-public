"""Add Step 7.11 (the browser UI) to notebooks/part1_one_agent.ipynb, after Step 7.10.

Idempotent: does nothing if Step 7.11 is already there. Cells start with '# --- Step 7.11' so
make_chapter_labs.py leaves them out of ui/aegis_runtime.py.
"""
import json
import uuid
from pathlib import Path

NB = Path(__file__).resolve().parents[1] / "notebooks" / "part1_one_agent.ipynb"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


CELLS = [
    md("""
## Step 7.11: Give Aegis a front end

Until now, every conversation happened in a notebook cell. Here Aegis gets two windows: one for the employee who reports a problem, one for the analyst who works the case. They run as two programs.

- **The API** (`aegis_api.py`, FastAPI) loads Aegis as it stands at the end of this chapter and holds every rule: who may see which events, who may answer which question, and when an answer is accepted. It streams each run's events as they happen.
- **The UI** (`aegis_ui.py`, Streamlit) holds no rules. It shows what the API sends the person who is signed in, and sends back what they click.

The browser only ever talks to the UI, and the UI talks to the API inside this machine. So if the UI shows an employee something they shouldn't see, that's a bug in the API, not in the page.

You start both programs from Colab's Terminal, because a cell that runs a server never finishes. Three cells do the rest: one gets the files, one checks the API, and one shows the UI in this notebook. If you used Run all, Steps 7.11b and 7.11c ran before the servers did; run them again after the Terminal step.
"""),
    code("""
# --- Step 7.11a: get the UI files ---
import os, subprocess, sys, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
UI_FILES = ["aegis_api.py", "aegis_ui.py", "aegis_runtime.py", "aegis_runtime.sha256"]
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore", "fastapi", "uvicorn", "streamlit", "requests"],
               check=True)

clone = next((p for p in (Path("Chapter Lab Notebooks/ui"), Path("ui")) if (p / "aegis_api.py").exists()), None)
if clone:                                          # a clone of the repo: use its files
    UI_DIR = clone.resolve()
else:                                              # Colab: fetch them from the repo
    UI_DIR = Path("aegis_ui").resolve()
    UI_DIR.mkdir(exist_ok=True)
    for name in UI_FILES:
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui/' + name)}"
        with urllib.request.urlopen(url, timeout=30) as response:
            (UI_DIR / name).write_bytes(response.read())

print("UI files are in", UI_DIR)
print("\\nOpen the Terminal and run these commands:\\n")
for name in ("AEGIS_REPO_URL", "AEGIS_CONFIG_URL", "AEGIS_EVIDENCE_URL"):   # the Terminal doesn't see this notebook's settings
    if os.environ.get(name):
        print(f'export {name}="{os.environ[name]}"')
print(f'cd "{UI_DIR}"')
print("uvicorn aegis_api:app --host 127.0.0.1 --port 8000 > api.log 2>&1 &")
print("streamlit run aegis_ui.py --server.port 8501 --server.headless true "
      "--server.enableCORS false --server.enableXsrfProtection false")
"""),
    md("""
### Start the API and the UI in the Terminal

In Colab, open the Terminal (the terminal icon at the bottom of the left sidebar). Paste the commands the cell above printed. If the notebook reads its files from somewhere other than the main branch, they start with `export` lines that point the Terminal to the same place. The rest do this:

1. `cd` moves into the folder with the UI files.
2. `uvicorn aegis_api:app ... &` starts the API in the background and writes its log to `api.log`. It loads Aegis, which takes about ten seconds.
3. `streamlit run aegis_ui.py ...` starts the UI in the foreground. Leave the Terminal open; closing it or pressing Ctrl+C stops the UI.

The API runs the scripted model, so every run gives the results this chapter describes. To use Gemma instead, start the API with `AEGIS_UI_MODEL=gemma uvicorn aegis_api:app --host 127.0.0.1 --port 8000 > api.log 2>&1 &`. Gemma must be running (Step 0).

Colab shows the UI inside the notebook through its own proxy, so the Streamlit command turns off two browser checks (`enableCORS` and `enableXsrfProtection`) that the proxy would otherwise trip. That's fine for a lab on synthetic data. A production deployment keeps them on and puts the UI behind your single sign-on.
"""),
    code("""
# --- Step 7.11b: check that the API is up ---
import json as _json, urllib.request

try:
    with urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=5) as response:
        health = _json.loads(response.read())
    if health["ready"]:
        print(f"The API is up and Aegis is loaded ({health['mode']} model). Run the next cell.")
    else:
        print("The API is up and still loading Aegis:", health["error"] or "wait a few seconds and run this cell again.")
except OSError:
    print("The API isn't answering yet. Start it in the Terminal (Step 7.11a printed the commands), "
          "wait about ten seconds, and run this cell again. Its log is api.log in the UI folder.")
"""),
    code("""
# --- Step 7.11c: show the UI ---
import urllib.request

try:
    urllib.request.urlopen("http://127.0.0.1:8501/_stcore/health", timeout=5)
    running = True
except OSError:
    running = False
    print("The UI isn't running yet. Start it in the Terminal (Step 7.11a printed the commands), "
          "then run this cell again.")
if running:
    try:
        from google.colab import output           # Colab: show it in this notebook, through Colab's proxy
        output.serve_kernel_port_as_iframe(8501, height=900)
    except ImportError:                           # not in Colab
        print("Open http://localhost:8501 in your browser.")
"""),
    md("""
### Try it

The sidebar's **Signed in as** menu picks whose credentials the UI presents. It stands in for your company's single sign-on; the API checks the credentials on every request. Work through three cases, switching people as you go.

1. **A denied prompt.** As employee userid122, report: *"I got a phone prompt to approve a sign-in I didn't ask for. I hit deny."* Aegis asks you one closed question. Answer it, then switch to the analyst and open the case. Triage escalates, and the timeline shows every event, including the question and your answer.
2. **A claim of legitimacy.** As userid122, report: *"Weird prompt this morning but that was me."* The employee view now waits. Switch to the analyst: the question to verify the claim is addressed to you, not to the employee. Answer *not confirmed* and watch Investigation's plan check off step by step, then its decision.
3. **No sign-in record.** As userid999, report anything. Aegis can't ask about a sign-in it can't find, so the case waits on the employee. As the analyst, press **Expire this intake now**, which stands in for the deadline passing. The case goes to an analyst with the missing fields named.

Two more things to try. Switch to userid999 and look for userid122's cases; the API won't list them. Then, as the employee, compare what you see with the analyst's timeline for the same case. The employee never sees the plan, the risk level, or the analyst's question.
"""),
]


def main():
    nb = json.loads(NB.read_text(encoding="utf-8"))
    sources = ["".join(c["source"]) for c in nb["cells"]]
    if any(s.startswith("# --- Step 7.11") for s in sources):
        print("Step 7.11 is already in the notebook.")
        return
    at = next(i for i, s in enumerate(sources) if s.startswith("# --- Step 7.10")) + 1
    assert sources[at].startswith("## Where this leaves Aegis"), sources[at][:60]
    nb["cells"][at:at] = CELLS
    NB.write_text(json.dumps(nb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Added Step 7.11 ({len(CELLS)} cells) before cell {at + len(CELLS)}.")


if __name__ == "__main__":
    main()
