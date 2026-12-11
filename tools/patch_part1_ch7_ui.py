"""Step 7.10 in notebooks/part1_one_agent.ipynb: start the Chapter 7 UI from Colab and open it in its own tab.

Replaces any earlier Step 7.10 and inserts it after "Check your work" (the tests). Code cells
start with '# --- Step 7.10' so make_chapter_labs.py leaves them out of ui/aegis_runtime.py.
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
## Step 7.10: Give Aegis a front end

Until now, every conversation happened in a notebook cell. Here Aegis becomes a small web application with two views, one for the employee who reports a problem and one for the analyst who works the case. It runs as two programs.

- **The API** (`app/api.py`, FastAPI) holds every rule. It decides who may see a case, who may answer a question, and when an answer or a review is accepted, and it refuses a close that R15 doesn't allow. Behind it, `app/workflow.py` runs two LangGraph graphs. The intake graph (`prepare → ask → record_claim → analyst_review`) pauses with `interrupt()` for the employee and again for the analyst, and resumes with `Command(resume=...)` from checkpoints in SQLite. The Chapter 6 graph runs Triage, then Investigation if Triage asks for it, through `aegis_ch6_adapter.py`, which loads Aegis as it stands at the end of this chapter.
- **The UI** (`app/ui.py`, Streamlit) holds no rules. It shows what the API sends the person who is signed in, and sends back what they click.

Listing 7.11 shows the API's two most important rules, the answer endpoint and the review endpoint, from `app/api.py`. The browser only ever talks to the UI, and the UI talks to the API inside this runtime. So if the UI shows an employee something they shouldn't see, that's a bug in the API, not in the page.

Both programs run here in Colab, started by the cells below. Colab gives the UI its own web address, and you open it in a new browser tab like any other website.
"""),
    code("""
# --- Step 7.10a: get the console's files and run its tests ---
import json, os, shutil, subprocess, sys, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
UI_FILES = ["aegis_ch6_adapter.py", "aegis_runtime.py", "aegis_runtime.sha256", "requirements.txt", "pytest.ini",
            "app/__init__.py", "app/api.py", "app/bridge.py", "app/store.py", "app/ui.py", "app/workflow.py",
            "tests/__init__.py", "tests/fixture_handlers.py", "tests/test_aegis_adapter.py", "tests/test_api.py",
            "tests/test_langgraph_integration.py"]

UI_DIR = Path("aegis_console").resolve()
shutil.rmtree(UI_DIR, ignore_errors=True)
clone = next((p for p in (Path("Chapter Lab Notebooks/ui"), Path("ui")) if (p / "app" / "api.py").exists()), None)
for name in UI_FILES:
    (UI_DIR / name).parent.mkdir(parents=True, exist_ok=True)
    if clone:                                      # a clone of the repo: copy its files
        shutil.copy(clone / name, UI_DIR / name)
    else:                                          # Colab: fetch them from the repo
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui/' + name)}"
        with urllib.request.urlopen(url, timeout=30) as response:
            (UI_DIR / name).write_bytes(response.read())
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore", "-r",
                str(UI_DIR / "requirements.txt")], check=True)
tests = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--color=no"], cwd=UI_DIR,
                       capture_output=True, text=True)
print(tests.stdout.strip().splitlines()[-1])     # 19 passed: the API, both graphs, and the connected Aegis
for leftover in ("aegis_lab.db", "aegis_audit.jsonl", "demo.sqlite3", "graph_checkpoints.sqlite3"):
    for path in UI_DIR.glob(leftover + "*"):      # the tests' own records; the console starts clean
        path.unlink()
"""),
    code("""
# --- Step 7.10b: start the API and the UI ---
import time

API_PORT, UI_PORT = 8002, 8505
for proc in globals().get("AEGIS_SERVERS", []):   # rerun-safe: stop the copies this cell started before
    proc.terminate()
    proc.wait(timeout=10)
AEGIS_SERVERS = []

def answering(url, headers=None):
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers=headers or {}), timeout=5) as response:
            return response.read()
    except OSError:
        return None

if answering(f"http://127.0.0.1:{API_PORT}/docs") or answering(f"http://127.0.0.1:{UI_PORT}/_stcore/health"):
    raise RuntimeError(f"Something else is using port {API_PORT} or {UI_PORT}. "
                       "Restart the runtime, then run Step 7.10 again.")

UI_MODEL = "scripted"                             # "gemma" uses the live model, if Step 0 pulled it
servers_env = dict(os.environ, AEGIS_WORKFLOW_ENGINE="langgraph", AEGIS_ADAPTER_MODEL=UI_MODEL,
                   AEGIS_TRIAGE_HANDLER="aegis_ch6_adapter:triage",   # the real Triage and Investigation
                   AEGIS_INVESTIGATION_HANDLER="aegis_ch6_adapter:investigate",
                   AEGIS_API_URL=f"http://127.0.0.1:{API_PORT}")

try:                                              # Colab: the UI's own https address
    from google.colab import output
    UI_URL, UI_HOST = output.eval_js(f"google.colab.kernel.proxyPort({UI_PORT})"), "0.0.0.0"
except ImportError:                               # not in Colab
    UI_URL, UI_HOST = f"http://localhost:{UI_PORT}", "localhost"

# Streamlit refuses pages from origins it doesn't know. Allow Colab's address, and keep both checks on.
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(UI_URL))
(UI_DIR / ".streamlit").mkdir(exist_ok=True)
(UI_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\\nenableCORS = true\\nenableXsrfProtection = true\\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\\n\\n[browser]\\ngatherUsageStats = false\\n")

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.api:app", "--host", "127.0.0.1",
                        "--port", str(API_PORT)], cwd=UI_DIR, env=servers_env,
                       stdout=open(UI_DIR / "api.log", "w"), stderr=subprocess.STDOUT)
AEGIS_SERVERS.append(api)
print("Starting the API. It loads Aegis in the background, which takes about ten seconds.")
aegis = {}
for _ in range(120):
    if api.poll() is not None:
        break
    body = answering(f"http://127.0.0.1:{API_PORT}/lab/info", {"X-Demo-Key": "analyst-demo-only"})
    aegis = (json.loads(body).get("aegis") or {}) if body else {}
    if aegis.get("state") in ("ready", "failed"):
        break
    time.sleep(1)
if aegis.get("state") != "ready":
    raise RuntimeError(f"The API didn't load Aegis ({aegis.get('error') or 'it stopped or timed out'}). "
                       f"Read {UI_DIR / 'api.log'}.")

ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app/ui.py", "--server.port", str(UI_PORT),
                       "--server.address", UI_HOST, "--server.headless", "true"],
                      cwd=UI_DIR, env=servers_env, stdout=open(UI_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
AEGIS_SERVERS.append(ui)
for _ in range(30):
    if answering(f"http://127.0.0.1:{UI_PORT}/_stcore/health") or ui.poll() is not None:
        break
    time.sleep(1)
if not answering(f"http://127.0.0.1:{UI_PORT}/_stcore/health"):
    raise RuntimeError(f"The UI didn't start. Read {UI_DIR / 'ui.log'}.")
print(f"Aegis is loaded ({aegis.get('model')}) and the UI is running. Run the next cell to open it.")
"""),
    code("""
# --- Step 7.10c: open Aegis in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{UI_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open Aegis in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", UI_URL)
"""),
    md("""
The address works only in the browser where you're signed in to Colab, and only while this runtime is running. Both programs keep running in the background while you work. To stop them, choose **Runtime > Disconnect and delete runtime**, or run `for p in AEGIS_SERVERS: p.terminate()` in a new cell. If you'd rather run the console on your own computer, the `ui` folder in the repository has a `requirements.txt` and a launcher, `start_aegis.py`.

The API runs the scripted model, so every run gives the results this chapter describes. To use Gemma, change `UI_MODEL` to `"gemma"` in Step 7.10b and run it again.
"""),
    md("""
### Try it

The **Lab checklist** in the sidebar ticks itself off as you go. Run the cell under *Watch what LangGraph does* first, so you can read along in this notebook while you click in the Aegis tab.

1. In **Employee**, submit "I got a weird sign-in prompt."
2. Switch to **SOC analyst**. Under **Where the run is**, the map shows the intake graph paused at `ask`, and LangGraph's own readout says how many checkpoints it has saved. The checkpoint history is in the **LangGraph & SOC** tab.
3. Return to **Employee**, answer **No**, and send it.
4. Switch back to the analyst. The graph resumed from its checkpoint, ran `record_claim`, and paused again at `analyst_review`. This second pause waits for you.
5. Under **Complete the review**, Step 1 shows what the authentication logs say about this sign-in. Change the source IP and run it, and the API refuses, because Aegis builds the alert from the logs, not the form. Put the IP back and run **Triage → Investigation**. With a *No*, Triage escalates on its own. With a *Yes*, the answer is an unverified claim, so Triage asks for Investigation, which works through its four-step plan (user directory, authentication logs, past incidents, policy library) and cites the playbook it relied on. Open each evidence panel to see what the agents read. To see both paths, run one case answered *No* and another answered *Yes*.
6. In Step 2, choose **Close as benign** and submit without checking the verification box. The API refuses under R15, because the employee's answer is a claim, not evidence.
7. Choose **Ask the employee a follow-up**, pick a question, and submit. The graph loops back to `ask` and pauses for the employee again. Answer it as the employee, then return to the analyst view.
8. Finish the review. **Escalate** ends the graph. **Close as benign** ends it too, but only with the verification box checked. The map turns teal to the end, and the employee's view tells them the outcome.
9. Then try to break it. In **Employee**, open **Try to break it**. Send the same answer again, as if the request were replayed, and try to open the analyst queue. The API refuses both and says why. The page holds no rules, so going around it gets you nowhere.

Every report is a new graph with its own checkpoints. A finished case can't be rerun, and a question takes one answer. To start over with a clean slate, run Step 7.10a again.
"""),
    md("""
### Watch what LangGraph does

The cell below follows every case and says, in plain words, what happened at each step. It shows `interrupt()` pausing the graph, the checkpoint that keeps the question open, and `Command(resume=...)` picking up where it left off. It reads the cases with the analyst's lab key, since only an analyst may see every case. It checks for new events every second for ten minutes. Press the stop button to end it sooner; Aegis keeps running either way.
"""),
    code("""
# --- Step 7.10d: watch what LangGraph does as you click ---
import time

WATCH_MINUTES = 10
API = f"http://127.0.0.1:{API_PORT}"
ANALYST = {"X-Demo-Key": os.getenv("AEGIS_DEMO_ANALYST_KEY", "analyst-demo-only")}

SAYS = {
    "INTAKE_CREATED": "The employee sent a report, and the API created the case.",
    ("GRAPH_PAUSED", "ask"): "ask called interrupt(). The graph paused and LangGraph saved a checkpoint in SQLite.",
    "QUESTION_REQUESTED": "The question went to the employee. Nothing runs until they answer.",
    "ANSWER_RECORDED": "The employee answered. The API checked the question ID and version before accepting it.",
    ("GRAPH_RESUMED", "ask"): "Command(resume=...) loaded the checkpoint and finished ask, then record_claim ran.",
    ("GRAPH_PAUSED", "analyst_review"): "analyst_review called interrupt(). The graph paused again, this time for the analyst.",
    "ANALYST_REVIEW_REQUIRED": "The answer is an unverified claim, so the case waits for an analyst.",
    "REVIEW_SUBMITTED": "The analyst submitted a review. The API checked the role, the version, and R15 first.",
    ("GRAPH_RESUMED", "analyst_review"): "Command(resume=...) handed the analyst's decision to analyst_review.",
    "FOLLOW_UP_REQUESTED": "The analyst asked a follow-up, so the graph looped back to ask.",
    "REVIEW_COMPLETED": "The review is complete and the graph reached END.",
    "GRAPH_START_FAILED": "The graph failed to start. The case says so instead of pretending.",
    "SOC_GRAPH_STARTED": "The analyst handed verified alert fields to the Chapter 6 graph.",
    "TRIAGE_COMPLETED": "Triage decided.",
    "INVESTIGATION_COMPLETED": "Investigation decided.",
    "SOC_REVIEW_REQUIRED": "The decisions wait for analyst review.",
    "SOC_GRAPH_FAILED": "The Chapter 6 graph failed, and nothing was invented in its place.",
}


def events(case_id):
    request = urllib.request.Request(f"{API}/runs/{case_id}/events", headers=ANALYST)
    text = urllib.request.urlopen(request, timeout=10).read().decode()
    found, current = [], {}
    for line in text.splitlines():
        if line.startswith("id: "):
            current["seq"] = int(line[4:])
        elif line.startswith("event: "):
            current["type"] = line[7:]
        elif line.startswith("data: "):
            current["payload"] = json.loads(line[6:])
            found.append(current)
            current = {}
    return found


def get_json(path):
    return json.loads(urllib.request.urlopen(urllib.request.Request(API + path, headers=ANALYST), timeout=10).read())


seen = None                                       # events that already happened aren't narrated
print(f"Watching every case for {WATCH_MINUTES} minutes. Click around in the Aegis tab and read along here.\\n")
stop_at = time.time() + WATCH_MINUTES * 60
try:
    while time.time() < stop_at:
        cases = get_json("/analyst/intakes")["cases"]
        current = {(c["id"], e["seq"]): (c["id"], e) for c in reversed(cases) for e in events(c["id"])}
        if seen is not None:
            for key in sorted(current.keys() - seen, key=lambda k: k[1]):
                case_id, event = current[key]
                node = event["payload"].get("node")
                line = SAYS.get((event["type"], node)) or SAYS.get(event["type"], event["type"])
                if event["type"] in ("GRAPH_PAUSED", "GRAPH_RESUMED"):
                    steps = len(get_json(f"/analyst/runs/{case_id}/graph").get("checkpoint_steps", []))
                    line += f" Checkpoints saved for this case so far: {steps}."
                details = ", ".join(f"{k} {v}" for k, v in event["payload"].items()
                                    if k in ("status", "risk_level", "decision"))
                print(f"{time.strftime('%H:%M:%S')}  {case_id}  {line}" + (f" ({details})" if details else ""))
        seen = set(current)
        time.sleep(1)
except KeyboardInterrupt:
    pass
print("\\nStopped watching. Aegis is still running in its tab.")
"""),
]


def main():
    nb = json.loads(NB.read_text(encoding="utf-8"))
    src = lambda c: "".join(c["source"])
    first = next((i for i, c in enumerate(nb["cells"]) if src(c).startswith("## Step 7.10")), None)
    if first is not None:                          # replace the earlier Step 7.10, through its Try it cell
        last = next(i for i, c in enumerate(nb["cells"]) if i > first and src(c).startswith("# --- Step 7.10d"))
        del nb["cells"][first:last + 1]
    at = next(i for i, c in enumerate(nb["cells"]) if src(c).startswith("# --- Check your work")) + 1
    assert src(nb["cells"][at]).startswith("## Where this leaves Aegis"), src(nb["cells"][at])[:60]
    nb["cells"][at:at] = CELLS
    NB.write_text(json.dumps(nb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Step 7.10 is {len(CELLS)} cells, before cell {at + len(CELLS)}.")


if __name__ == "__main__":
    main()
