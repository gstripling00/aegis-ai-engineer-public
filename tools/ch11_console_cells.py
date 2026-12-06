# ===== markdown
## Step 11.14: Open the release review

The release review is the page a release manager and the SOC lead read before Aegis changes in production. **The API** (`aegis11_api.py`) loads Aegis as it stands at the end of this chapter, which runs the golden set, the judge calibration, a traced incident, and the drift check. **The page** (`aegis11_ui.py`) shows each criterion with its owner, what the baseline and the candidate measured, and the gate's verdict.
# ===== code
# --- Step 11.14a: get the console files and start both programs ---
import json, os, shutil, subprocess, sys, time, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
CONSOLE_FILES = ["aegis11_api.py", "aegis11_ui.py", "aegis11_runtime.py", "aegis11_runtime.sha256"]
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore",
                "fastapi", "uvicorn", "streamlit", "requests"], check=True)

CONSOLE_DIR = Path("aegis_console11").resolve()
for proc in globals().get("CONSOLE11_SERVERS", []):   # rerun-safe: stop the copies this cell started before
    proc.terminate()
    proc.wait(timeout=10)
CONSOLE11_SERVERS = []
shutil.rmtree(CONSOLE_DIR, ignore_errors=True)
CONSOLE_DIR.mkdir()
clone = next((p for p in (Path("Chapter Lab Notebooks/ui11"), Path("ui11")) if (p / "aegis11_api.py").exists()), None)
for name in CONSOLE_FILES:
    if clone:
        shutil.copy(clone / name, CONSOLE_DIR / name)
    else:
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui11/' + name)}"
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
    CONSOLE_URL, CONSOLE_HOST = output.eval_js("google.colab.kernel.proxyPort(8541)"), "0.0.0.0"
except ImportError:
    CONSOLE_URL, CONSOLE_HOST = "http://localhost:8541", "localhost"
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(CONSOLE_URL))
(CONSOLE_DIR / ".streamlit").mkdir(exist_ok=True)
(CONSOLE_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\nenableCORS = true\nenableXsrfProtection = true\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\n\n[browser]\ngatherUsageStats = false\n")

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "aegis11_api:app", "--host", "127.0.0.1", "--port", "8040"],
                       cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "api.log", "w"), stderr=subprocess.STDOUT)
CONSOLE11_SERVERS.append(api)
print("Starting the API. It loads Aegis, which takes about a minute, because it runs the golden set.")
health = {}
for _ in range(240):
    body = answering("http://127.0.0.1:8040/health")
    health = json.loads(body) if body else {}
    if health.get("ready") or health.get("error") or api.poll() is not None:
        break
    time.sleep(1)
if not health.get("ready"):
    raise RuntimeError(f"The API didn't load Aegis ({health.get('error') or 'it stopped'}). Read {CONSOLE_DIR / 'api.log'}.")
ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis11_ui.py", "--server.port", "8541",
                       "--server.address", CONSOLE_HOST, "--server.headless", "true"],
                      cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
CONSOLE11_SERVERS.append(ui)
for _ in range(30):
    if answering("http://127.0.0.1:8541/_stcore/health") or ui.poll() is not None:
        break
    time.sleep(1)
print("The API and the console are running. Run the next cell to open the console.")
# ===== code
# --- Step 11.14b: open the console in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{CONSOLE_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open the Aegis release review in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", CONSOLE_URL)
# ===== markdown
### Try it

1. Read the criteria table. The candidate's accuracy is 0.80, and it's blocked anyway. Which two criteria block it, and who owns them?
2. Open **Confusion** and find the three attacks the candidate closed.
3. Open **Trace** and follow ALT-1810 from Triage to the reset the identity team's agent carried out.
4. Open **Judge** and **Drift**. Which number would you check first if next week's release review looked worse?
