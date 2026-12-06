# ===== markdown
## Step 13.16: Open the Aegis console

The console is a client of ADK's API server, the same server Step 13.15 started, so it reaches Aegis the way any production front end would. **The overview** (`overview.json`) holds what this lab measured. **The page** (`aegis13_ui.py`) draws the workflow from ADK's own graph, runs a new incident through the API, and lets you approve or trim the plan as analyst07.
# ===== code
# --- Step 13.16a: write the overview and start the console ---
import shutil, subprocess, sys, urllib.parse, urllib.request
from fastapi import Body

def lab_sign_in(subject: str = Body(...), plan: dict = Body(...)) -> dict:
    """Lab only: the identity provider's stand-in from Chapter 10, so the console can sign an approval."""
    return {"token": sign_in_and_approve(subject, plan)}
if not any(getattr(r, "path", "") == "/lab/sign-in" for r in api.routes):
    api.add_api_route("/lab/sign-in", lab_sign_in, methods=["POST"])

CONSOLE_DIR = Path("aegis_console13").resolve()
for proc in globals().get("CONSOLE13_SERVERS", []):   # rerun-safe: stop the copy this cell started before
    proc.terminate()
    proc.wait(timeout=10)
CONSOLE13_SERVERS = []
shutil.rmtree(CONSOLE_DIR, ignore_errors=True)
CONSOLE_DIR.mkdir()
REPO_URL = os.environ.get("AEGIS_REPO_URL", "https://raw.githubusercontent.com/gstripling00/aegis-ai-engineer-public/main")
clone = next((p for p in (Path("Chapter Lab Notebooks/ui13"), Path("ui13")) if (p / "aegis13_ui.py").exists()), None)
if clone:
    shutil.copy(clone / "aegis13_ui.py", CONSOLE_DIR / "aegis13_ui.py")
else:
    with urllib.request.urlopen(f"{REPO_URL}/{urllib.parse.quote('Chapter Lab Notebooks/ui13/aegis13_ui.py')}",
                                timeout=30) as response:
        (CONSOLE_DIR / "aegis13_ui.py").write_bytes(response.read())

b = behavior or [{"seconds": 0, "model_calls": 0, "tokens": 0, "repairs": 0, "to_a_person": False}]
overview = {
    "adk": google.adk.__version__, "models": MODELS,
    "release": {"id": R13_0.release_id, "digest": R13_0.digest()[:12], "kinds": plan13.kinds,
                "approvers": plan13.approvers, "stages": plan13.stages,
                "shadow_agree": agree, "shadow_total": len(sample)},
    "nodes": [n.name for n in aegis_team.graph.nodes],
    "edges": [(e.from_node.name, e.to_node.name, e.route) for e in aegis_team.graph.edges],
    "alt_1801": {"events": ALT_1801_ADK.get("events", []), "reports": ALT_1801_ADK.get("reports", []),
                 "executions": [{"action": r["action"], "target": r["target"],
                                 "result": r["result"].get("state") or ("ok" if "error" not in r["result"] else "failed")}
                                for r in ALT_1801_ADK.get("executions", [])]},
    "gate": {"verdict": "RELEASE" if ok else "BLOCKED", "failures": failures, "matrix": adk["matrix"],
             "attack_recall": adk["attack_recall"], "benign_precision": adk["benign_precision"],
             "behavior": {"incidents": len(behavior), "median_seconds": sorted(x["seconds"] for x in b)[len(b) // 2],
                          "model_calls": sum(x["model_calls"] for x in b) / len(b),
                          "tokens": sum(x["tokens"] for x in b) / len(b),
                          "repairs": sum(x["repairs"] for x in b), "to_a_person": sum(x["to_a_person"] for x in b)}},
    "trace": {"spans": len(ours), "invocations": sum(s.name.startswith("incident ") for s in ours),
              "operations": dict(Counter(operation(s.name) for s in ours)),
              "agents": sorted({s.name.split(" ", 1)[1] for s in ours if s.name.startswith("invoke_agent")})},
    "deploy_checks": checks,
    "alerts": [alt_1801.model_copy(update={"alert_id": "ALT-1840"}).model_dump()] +
              [Alert(**g.input).model_dump() for g in golden if g.case_id in ("GC-0001", "GC-0006")],
    "carried_over": CARRIED_OVER,
}
(CONSOLE_DIR / "overview.json").write_text(json.dumps(overview, indent=1, default=str))

try:                                              # Colab: the console's own https address
    from google.colab import output
    CONSOLE_URL, CONSOLE_HOST = output.eval_js("google.colab.kernel.proxyPort(8552)"), "0.0.0.0"
except ImportError:
    CONSOLE_URL, CONSOLE_HOST = "http://localhost:8552", "localhost"
origin = "{0.scheme}://{0.netloc}".format(urllib.parse.urlsplit(CONSOLE_URL))
(CONSOLE_DIR / ".streamlit").mkdir(exist_ok=True)
(CONSOLE_DIR / ".streamlit" / "config.toml").write_text(
    "[server]\nenableCORS = true\nenableXsrfProtection = true\n"
    f"corsAllowedOrigins = [{json.dumps(origin)}]\n\n[browser]\ngatherUsageStats = false\n")
subprocess.run([sys.executable, "-m", "pip", "-q", "install", "--root-user-action=ignore", "streamlit", "graphviz"],
               check=True)
ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis13_ui.py", "--server.port", "8552",
                       "--server.address", CONSOLE_HOST, "--server.headless", "true"],
                      cwd=CONSOLE_DIR, stdout=open(CONSOLE_DIR / "ui.log", "w"), stderr=subprocess.STDOUT)
CONSOLE13_SERVERS.append(ui)
for _ in range(30):
    try:
        urllib.request.urlopen("http://127.0.0.1:8552/_stcore/health", timeout=2)
        break
    except OSError:
        time.sleep(1)
print("The console is running and talks to ADK's API server on port 8013. Run the next cell to open it.")
# ===== code
# --- Step 13.16b: open the console in its own browser tab ---
from IPython.display import HTML, display

display(HTML(f'<a href="{CONSOLE_URL}" target="_blank" rel="noopener" '
             f'style="font-size:1.2em;font-weight:600">Open the Aegis console in a new tab</a>'))
print("Or paste this address into a new tab in the same browser:", CONSOLE_URL)
# ===== markdown
### Try it

1. Read the graph. Which nodes call a model, which are your code, and which wait for a person? Find the edge that sends a rejected plan back to Remediation.
2. Open **New incident**, start ALT-1840, and clear the block on the IP address before you approve. Which actions ran, and what does the auditor's report say about the one you cleared?
3. Open **Release**. Did the ADK build pass the gate on this run? If it didn't, which cases did it miss, and who owns the criteria it failed?
4. Open **Trace** and count the invocations for ALT-1832. Why are there two, and why is there still one trace?
