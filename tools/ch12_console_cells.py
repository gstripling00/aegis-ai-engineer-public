# ===== markdown
## Step 12.13: Open the release pipeline

The release pipeline is the page a release manager and the platform engineer on call read while Aegis changes in production. **The API** (`aegis12_api.py`) loads Aegis as it stands at the end of this chapter, which runs three candidate releases through review, CI, the gate, a shadow run, and the canary steps, then carries paused runs across a deploy. **The page** (`aegis12_ui.py`) shows each release's path and result, the runs in flight, the error budgets, what each routing policy costs, and the deploy checks.
# ===== code
# --- Step 12.13a: get the console files and start both programs ---
import json, os, shutil, subprocess, sys, time, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
CONSOLE_FILES = ["aegis12_api.py", "aegis12_ui.py", "aegis12_runtime.py", "aegis12_runtime.sha256"]
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore",
                "fastapi", "uvicorn", "streamlit", "requests"], check=True)

CONSOLE_DIR = Path("aegis_console12").resolve()
for proc in globals().get("CONSOLE12_SERVERS", []):   # rerun-safe: stop the copies this cell started before
    proc.terminate()
    proc.wait(timeout=10)
CONSOLE12_SERVERS = []
shutil.rmtree(CONSOLE_DIR, ignore_errors=True)
CONSOLE_DIR.mkdir()
clone = next((p for p in (Path("Chapter Lab Notebooks/ui12"), Path("ui12")) if (p / "aegis12_api.py").exists()), None)
for name in CONSOLE_FILES:
    if clone:
        shutil.copy(clone / name, CONSOLE_DIR / name)
    else:
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui12/' + name)}"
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
    CONSOLE_URL, CONSOLE_HOST = output.eval_js("google.colab.kernel.proxyPort(8551)"), "0.0.0.0"
except ImportError:
    CONSOLE_URL, CONSOLE_HOST = "http://localhost:8551", "localhost"
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(CONSOLE_URL))
(CONSOLE_DIR / ".streamlit").mkdir(exist_ok=True)
(CONSOLE_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\nenableCORS = true\nenableXsrfProtection = true\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\n\n[browser]\ngatherUsageStats = false\n")

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "aegis12_api:app", "--host", "127.0.0.1", "--port", "8050"],
                       cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "api.log", "w"), stderr=subprocess.STDOUT)
CONSOLE12_SERVERS.append(api)
print("Starting the API. It loads Aegis, which takes about a minute, because it runs every release through the pipeline.")
health = {}
for _ in range(240):
    body = answering("http://127.0.0.1:8050/health")
    health = json.loads(body) if body else {}
    if health.get("ready") or health.get("error") or api.poll() is not None:
        break
    time.sleep(1)
if not health.get("ready"):
    raise RuntimeError(f"The API didn't load Aegis ({health.get('error') or 'it stopped'}). Read {CONSOLE_DIR / 'api.log'}.")
ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis12_ui.py", "--server.port", "8551",
                       "--server.address", CONSOLE_HOST, "--server.headless", "true"],
                      cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
CONSOLE12_SERVERS.append(ui)
for _ in range(30):
    if answering("http://127.0.0.1:8551/_stcore/health") or ui.poll() is not None:
        break
    time.sleep(1)
print("The API and the console are running. Run the next cell to open the console.")
# ===== code
# --- Step 12.13b: open the console in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{CONSOLE_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open the Aegis release pipeline in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", CONSOLE_URL)
# ===== markdown
### Try it

1. Read the pipeline table. r12.2 passed the gate and its shadow run. Where did it stop, and what did the canary see that the golden set didn't?
2. Open **Canary** and compare r12.2's decided share at 25% with r12.4's.
3. Open **In flight** and find ALT-1820. Which release finished it, and why not the stable one?
4. Open **Error budgets**, then **Cost and routing**. Which policy would you ship, and what would make you change your mind?
