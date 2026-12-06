# ===== markdown
## Step 10.13: Open the security review

The security review is the page the security lead and the SOC lead read together. **The API** (`aegis10_api.py`) loads Aegis as it stands at the end of this chapter, which runs the red team before and after every control in this lab. **The page** (`aegis10_ui.py`) shows each attack and whether a control held, before and after, then the attack surface, every recorded refusal with its reason, the containment policy's decisions, and a kill switch for each agent.
# ===== code
# --- Step 10.13a: get the console files and start both programs ---
import json, os, shutil, subprocess, sys, time, urllib.parse, urllib.request
from pathlib import Path

REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
CONSOLE_FILES = ["aegis10_api.py", "aegis10_ui.py", "aegis10_runtime.py", "aegis10_runtime.sha256"]
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore",
                "fastapi", "uvicorn", "streamlit", "requests"], check=True)

CONSOLE_DIR = Path("aegis_console10").resolve()
for proc in globals().get("CONSOLE10_SERVERS", []):   # rerun-safe: stop the copies this cell started before
    proc.terminate()
    proc.wait(timeout=10)
CONSOLE10_SERVERS = []
shutil.rmtree(CONSOLE_DIR, ignore_errors=True)
CONSOLE_DIR.mkdir()
clone = next((p for p in (Path("Chapter Lab Notebooks/ui10"), Path("ui10")) if (p / "aegis10_api.py").exists()), None)
for name in CONSOLE_FILES:
    if clone:
        shutil.copy(clone / name, CONSOLE_DIR / name)
    else:
        url = f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui10/' + name)}"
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
    CONSOLE_URL, CONSOLE_HOST = output.eval_js("google.colab.kernel.proxyPort(8531)"), "0.0.0.0"
except ImportError:
    CONSOLE_URL, CONSOLE_HOST = "http://localhost:8531", "localhost"
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(CONSOLE_URL))
(CONSOLE_DIR / ".streamlit").mkdir(exist_ok=True)
(CONSOLE_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\nenableCORS = true\nenableXsrfProtection = true\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\n\n[browser]\ngatherUsageStats = false\n")

api = subprocess.Popen([sys.executable, "-m", "uvicorn", "aegis10_api:app", "--host", "127.0.0.1", "--port", "8030"],
                       cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "api.log", "w"), stderr=subprocess.STDOUT)
CONSOLE10_SERVERS.append(api)
print("Starting the API. It loads Aegis, which takes about a minute, because it runs the red team twice.")
health = {}
for _ in range(240):
    body = answering("http://127.0.0.1:8030/health")
    health = json.loads(body) if body else {}
    if health.get("ready") or health.get("error") or api.poll() is not None:
        break
    time.sleep(1)
if not health.get("ready"):
    raise RuntimeError(f"The API didn't load Aegis ({health.get('error') or 'it stopped'}). Read {CONSOLE_DIR / 'api.log'}.")
ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis10_ui.py", "--server.port", "8531",
                       "--server.address", CONSOLE_HOST, "--server.headless", "true"],
                      cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
CONSOLE10_SERVERS.append(ui)
for _ in range(30):
    if answering("http://127.0.0.1:8531/_stcore/health") or ui.poll() is not None:
        break
    time.sleep(1)
print("The API and the console are running. Run the next cell to open the console.")
# ===== code
# --- Step 10.13b: open the console in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{CONSOLE_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open the Aegis security review in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", CONSOLE_URL)
# ===== markdown
### Try it

1. Read the red-team table. Ten attacks got through before this chapter. Which entries did they come in by, and which control holds each one now?
2. Open **Attack surface** and find the four entries whose identity came from a string the caller sent.
3. Open **Refusals**. Every block names its layer, its rule, and what it saw. Find the poisoned tool description and the rule that caught it.
4. Open **Kill switch**, contain the Remediation agent, and run the test incident. Where does the incident go? Restore the agent when you're done.
