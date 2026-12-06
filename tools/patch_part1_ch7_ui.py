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

- **The API** (`aegis_api.py`, FastAPI) loads Aegis as it stands at the end of this chapter and holds every rule. It decides who may see which events, who may answer which question, and when an answer is accepted, and it streams each run's events as they happen.
- **The UI** (`aegis_ui.py`, Streamlit) holds no rules. It shows what the API sends the person who is signed in, and sends back what they click.

Listing 7.11 shows the API's two most important rules, `visible()` and the answer endpoint, from `aegis_api.py`. The browser only ever talks to the UI, and the UI talks to the API inside this runtime. So if the UI shows an employee something they shouldn't see, that's a bug in the API, not in the page.

Both programs run here in Colab, started by the cells below. Colab gives the UI its own web address, and you open it in a new browser tab like any other website.
"""),
    code("""
# --- Step 7.10a: get the UI files ---
import json, os, shutil, subprocess, sys, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
UI_FILES = ["aegis_api.py", "aegis_ui.py", "aegis_runtime.py", "aegis_runtime.sha256"]
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore",
                "fastapi", "uvicorn", "streamlit", "requests"], check=True)

UI_DIR = Path("aegis_ui").resolve()
shutil.rmtree(UI_DIR, ignore_errors=True)
UI_DIR.mkdir()
clone = next((p for p in (Path("Chapter Lab Notebooks/ui"), Path("ui")) if (p / "aegis_api.py").exists()), None)
for name in UI_FILES:
    if clone:                                      # a clone of the repo: copy its files
        shutil.copy(clone / name, UI_DIR / name)
    else:                                          # Colab: fetch them from the repo
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui/' + name)}"
        with urllib.request.urlopen(url, timeout=30) as response:
            (UI_DIR / name).write_bytes(response.read())
print("UI files are in", UI_DIR)
"""),
    code("""
# --- Step 7.10b: start the API and the UI ---
import time

for proc in globals().get("AEGIS_SERVERS", []):   # rerun-safe: stop the copies this cell started before
    proc.terminate()
    proc.wait(timeout=10)
AEGIS_SERVERS = []

def answering(url):
    try:
        with urllib.request.urlopen(url, timeout=2) as response:
            return response.read()
    except OSError:
        return None

if answering("http://127.0.0.1:8000/health") or answering("http://127.0.0.1:8501/_stcore/health"):
    raise RuntimeError("Something else is using port 8000 or 8501. Restart the runtime, then run Step 7.10 again.")

UI_MODEL = "scripted"                             # "gemma" uses the live model, if Step 0 pulled it
servers_env = dict(os.environ, AEGIS_UI_MODEL=UI_MODEL)   # the API reads Aegis's files from where this notebook does

try:                                              # Colab: the UI's own https address
    from google.colab import output
    UI_URL, UI_HOST = output.eval_js("google.colab.kernel.proxyPort(8501)"), "0.0.0.0"
except ImportError:                               # not in Colab
    UI_URL, UI_HOST = "http://localhost:8501", "localhost"

# Streamlit refuses pages from origins it doesn't know. Allow Colab's address, and keep both checks on.
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(UI_URL))
(UI_DIR / ".streamlit").mkdir(exist_ok=True)
(UI_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\\nenableCORS = true\\nenableXsrfProtection = true\\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\\n\\n[browser]\\ngatherUsageStats = false\\n")

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "aegis_api:app", "--host", "127.0.0.1", "--port", "8000"],
                       cwd=UI_DIR, env=servers_env, stdout=open(UI_DIR / "api.log", "w"), stderr=subprocess.STDOUT)
AEGIS_SERVERS.append(api)
print("Starting the API. It loads Aegis, which takes about ten seconds.")
health = {}
for _ in range(90):
    if api.poll() is not None:
        break
    body = answering("http://127.0.0.1:8000/health")
    health = json.loads(body) if body else {}
    if health.get("ready") or health.get("error"):
        break
    time.sleep(1)
if not health.get("ready"):
    raise RuntimeError(f"The API didn't load Aegis ({health.get('error') or 'it stopped or timed out'}). "
                       f"Read {UI_DIR / 'api.log'}.")

ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis_ui.py", "--server.port", "8501",
                       "--server.address", UI_HOST, "--server.headless", "true"],
                      cwd=UI_DIR, env=servers_env, stdout=open(UI_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
AEGIS_SERVERS.append(ui)
for _ in range(30):
    if answering("http://127.0.0.1:8501/_stcore/health") or ui.poll() is not None:
        break
    time.sleep(1)
if not answering("http://127.0.0.1:8501/_stcore/health"):
    raise RuntimeError(f"The UI didn't start. Read {UI_DIR / 'ui.log'}.")
print(f"The API is ready ({health['mode']} model) and the UI is running. Run the next cell to open it.")
"""),
    code("""
# --- Step 7.10c: open Aegis in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{UI_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open Aegis in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", UI_URL)
"""),
    md("""
The address works only in the browser where you're signed in to Colab, and only while this runtime is running. Both programs keep running in the background while you work. To stop them, choose **Runtime > Disconnect and delete runtime**, or run `for p in AEGIS_SERVERS: p.terminate()` in a new cell. If you'd rather run the UI on your own computer, the `ui` folder in the repository also has a `requirements.txt` and a launcher, `start_aegis.py`.

The API runs the scripted model, so every run gives the results this chapter describes. To use Gemma, change `UI_MODEL` to `"gemma"` in Step 7.10b and run it again.
"""),
    md("""
### Try it

The **Signed in as** menu in the sidebar picks whose credentials the UI presents. It stands in for your company's single sign-on, and the API checks the credentials on every request. Below it, the **Lab checklist** ticks itself off as you work. Run the cell under *Watch what LangGraph does* first, so you can read along in this notebook while you click in the Aegis tab.

1. **A denied prompt.** As employee userid122, report *"I got a phone prompt to approve a sign-in I didn't ask for. I hit deny."* Aegis asks you one closed question. Answer it, then switch to the analyst and open the case. Triage escalates, and the timeline shows every event, including the question and your answer.
2. **A claim of legitimacy.** As userid122, report *"Weird prompt this morning but that was me."* The employee view now waits, because the question to verify the claim goes to the analyst, not the employee. Switch to the analyst. The map under **Where the run is** shows the intake paused at `ask`, and LangGraph's own readout says how many checkpoints it has saved. Answer *not confirmed* and watch the map fill in as Investigation works through its plan.
3. **No sign-in record.** As userid999, report anything. Aegis can't ask about a sign-in it can't find, so the case waits on the employee. As the analyst, press **Expire this intake now**, which stands in for the deadline passing. The map shows the case going to the analyst queue instead of Triage.

Then try to break it. As userid122, open **Try to break it**. Ask for someone else's case, and answer the analyst's question yourself by guessing its ID. The API refuses both and says why. The page holds no rules, so going around the page gets you nowhere.
"""),
    md("""
### Watch what LangGraph does

The cell below follows every case as it happens and says, in plain words, what LangGraph and the checks did at each step. It's where you see `interrupt()` pause the graph, the checkpoint that keeps the question open, and `Command(resume=...)` pick up where it left off. It reads the feed with the analyst's lab credentials, since only an analyst may watch every case. It runs for ten minutes; press the stop button to end it sooner. Aegis keeps running either way.
"""),
    code("""
# --- Step 7.10d: watch what LangGraph does as you click ---
import time

WATCH_MINUTES = 10


def narrate(event):
    d = event["data"]
    return {
        "INTAKE_RECEIVED": f"Report from {d.get('user_id')}. The intake graph starts, and collect fills in "
                           "what the report and the systems already answer.",
        "QUESTION_REQUESTED": f"ask called interrupt() for {d.get('slot')}. The graph paused and LangGraph saved "
                              f"a checkpoint in SQLite. It waits for {d.get('to')}.",
        "ANSWER_ACCEPTED": f"{d.get('from')} answered {d.get('value')}. The API checked who may answer, then "
                           "Command(resume=...) restarted the graph from its checkpoint.",
        "INTAKE_READY": f"to_alert built alert {d.get('alert_id')} and the intake graph ended. Triage runs next.",
        "INTAKE_EXPIRED": "The deadline passed. update_state() marked the intake expired, and the graph ran to its end.",
        "ROUTED_TO_ANALYST": f"No alert, because nobody can fill {', '.join(d.get('missing', []))}. "
                             "The case goes to an analyst.",
        "DECISION_ACCEPTED": f"{d.get('agent', '').capitalize()} decided {d.get('status')} with risk "
                             f"{d.get('risk_level')}, and the decision passed every check.",
        "DECISION_REJECTED": f"{d.get('agent', '').capitalize()}'s decision failed a check ({d.get('outcome')}), "
                             "so Aegis did not accept it.",
        "PLAN_ACCEPTED": f"Investigation's plan from {d.get('source')} passed validate_plan "
                         f"with {len(d.get('steps', []))} steps.",
        "TOOL_COMPLETED": f"Step {d.get('step_id')} ran {d.get('tool')}"
                          + (f" and got {d['items']} item{'s' if d['items'] != 1 else ''}." if d.get("items") is not None else "."),
        "PLAN_REVISED": f"The plan changed at {d.get('step')}. {d.get('change')}",
        "RUN_FINISHED": f"The run finished ({d.get('outcome')}).",
    }.get(event["type"], event["type"])


analyst = next(v for v in json.loads((UI_DIR / "ui_sessions.json").read_text()).values() if v["role"] == "analyst")
feed = urllib.request.Request("http://127.0.0.1:8000/feed", headers={"Authorization": f"Bearer {analyst['token']}"})
print(f"Watching every case for {WATCH_MINUTES} minutes. Click around in the Aegis tab and read along here.\\n")
stop_at = time.time() + WATCH_MINUTES * 60
try:
    with urllib.request.urlopen(feed, timeout=30) as stream:
        for raw in stream:                        # the API sends a keep-alive line every half second
            if time.time() > stop_at:
                break
            line = raw.decode().strip()
            if line.startswith("data: "):
                event = json.loads(line[len("data: "):])
                stamp = time.strftime("%H:%M:%S", time.localtime(event["at"]))
                print(f"{stamp}  {event['report_id']}  {narrate(event)}")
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
        last = next(i for i, c in enumerate(nb["cells"]) if i > first and src(c).startswith("### Try it"))
        del nb["cells"][first:last + 1]
    at = next(i for i, c in enumerate(nb["cells"]) if src(c).startswith("# --- Check your work")) + 1
    assert src(nb["cells"][at]).startswith("## Where this leaves Aegis"), src(nb["cells"][at])[:60]
    nb["cells"][at:at] = CELLS
    NB.write_text(json.dumps(nb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Step 7.10 is {len(CELLS)} cells, before cell {at + len(CELLS)}.")


if __name__ == "__main__":
    main()
