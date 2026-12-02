"""Step 7.11 in notebooks/part1_one_agent.ipynb: run the Chapter 7 UI on your own computer.

Replaces any earlier Step 7.11 (the Colab Terminal version) and inserts it after Step 7.10. Code cells
start with '# --- Step 7.11' so make_chapter_labs.py leaves them out of ui/aegis_runtime.py.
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

Until now, every conversation happened in a notebook cell. Here Aegis becomes a small web application with two views, one for the employee who reports a problem and one for the analyst who works the case. It runs as two programs.

- **The API** (`aegis_api.py`, FastAPI) loads Aegis as it stands at the end of this chapter and holds every rule. It decides who may see which events, who may answer which question, and when an answer is accepted, and it streams each run's events as they happen.
- **The UI** (`aegis_ui.py`, Streamlit) holds no rules. It shows what the API sends the person who is signed in, and sends back what they click.

The browser only ever talks to the UI, and the UI talks to the API on the same machine. So if the UI shows an employee something they shouldn't see, that's a bug in the API, not in the page.

A web application runs where a browser can reach it, so this step runs on your own computer, not in Colab. The cell below packages the two programs, Aegis itself (`aegis_runtime.py`, pinned by its hash like the start file), and a launcher, and downloads them as `aegis_ui.zip`.
"""),
    code("""
# --- Step 7.11a: package the UI for your computer ---
import json, os, shutil, urllib.parse, urllib.request, zipfile
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
UI_FILES = ["aegis_api.py", "aegis_ui.py", "aegis_runtime.py", "aegis_runtime.sha256",
            "requirements.txt", "start_aegis.py"]

UI_DIR = Path("aegis_ui")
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

# Where this notebook reads Aegis's files from, so the copy on your computer reads the same ones
settings = {name: os.environ[name] for name in ("AEGIS_REPO_URL", "AEGIS_CONFIG_URL", "AEGIS_EVIDENCE_URL")
            if os.environ.get(name)}
(UI_DIR / "aegis_settings.json").write_text(json.dumps(settings, indent=2))

with zipfile.ZipFile("aegis_ui.zip", "w", zipfile.ZIP_DEFLATED) as bundle:
    for path in sorted(UI_DIR.iterdir()):
        bundle.write(path, f"aegis_ui/{path.name}")
print("Packaged:", ", ".join(sorted(p.name for p in UI_DIR.iterdir())))
try:
    from google.colab import files
    files.download("aegis_ui.zip")                 # your browser saves it to your Downloads folder
    print("Downloading aegis_ui.zip to your computer.")
except ImportError:                                # not in Colab
    print("The package is", Path("aegis_ui.zip").resolve())
"""),
    md("""
### Run it on your computer

You need Python 3.11 or later. Unzip `aegis_ui.zip`, open a terminal, and move into the `aegis_ui` folder. On macOS or Linux, run these four commands.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python start_aegis.py
```

On Windows, in PowerShell, run these.

```powershell
py -m venv .venv
.venv\\Scripts\\Activate.ps1
pip install -r requirements.txt
python start_aegis.py
```

The first two commands create a virtual environment, a private set of packages for this project, so nothing you install touches the rest of your computer. The install takes a few minutes the first time. `start_aegis.py` starts the API, waits while it loads Aegis, starts the UI, and opens `http://localhost:8501` in your browser. Both programs listen only on your own machine, so nobody else on your network can reach them. Leave the terminal open while you work, and press Ctrl+C there to stop both programs.

The API runs the scripted model, so every run gives the results this chapter describes. To use Gemma instead, install Ollama on your computer, run `ollama pull gemma4:e4b`, and start Aegis with `python start_aegis.py --model gemma`.
"""),
    md("""
### Try it

The **Signed in as** menu in the sidebar picks whose credentials the UI presents. It stands in for your company's single sign-on, and the API checks the credentials on every request. Work through three cases, switching people as you go.

1. **A denied prompt.** As employee userid122, report *"I got a phone prompt to approve a sign-in I didn't ask for. I hit deny."* Aegis asks you one closed question. Answer it, then switch to the analyst and open the case. Triage escalates, and the timeline shows every event, including the question and your answer.
2. **A claim of legitimacy.** As userid122, report *"Weird prompt this morning but that was me."* The employee view now waits, because the question to verify the claim goes to the analyst, not the employee. Switch to the analyst, answer *not confirmed*, and watch Investigation's plan check off step by step, then its decision.
3. **No sign-in record.** As userid999, report anything. Aegis can't ask about a sign-in it can't find, so the case waits on the employee. As the analyst, press **Expire this intake now**, which stands in for the deadline passing. The case goes to an analyst with the missing fields named.

Two more things to try. Switch to userid999 and look for userid122's cases, and you'll find the API won't list them. Then, as the employee, compare what you see with the analyst's timeline for the same case. The employee never sees the plan, the risk level, or the analyst's question.
"""),
]


def main():
    nb = json.loads(NB.read_text(encoding="utf-8"))
    src = lambda c: "".join(c["source"])
    first = next((i for i, c in enumerate(nb["cells"]) if src(c).startswith("## Step 7.11")), None)
    if first is not None:                          # replace the earlier Step 7.11, through its Try it cell
        last = next(i for i, c in enumerate(nb["cells"]) if i > first and src(c).startswith("### Try it"))
        del nb["cells"][first:last + 1]
    at = next(i for i, c in enumerate(nb["cells"]) if src(c).startswith("# --- Step 7.10")) + 1
    assert src(nb["cells"][at]).startswith("## Where this leaves Aegis"), src(nb["cells"][at])[:60]
    nb["cells"][at:at] = CELLS
    NB.write_text(json.dumps(nb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Step 7.11 is {len(CELLS)} cells, before cell {at + len(CELLS)}.")


if __name__ == "__main__":
    main()
