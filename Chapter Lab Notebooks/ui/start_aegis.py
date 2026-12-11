"""Start Aegis's Chapter 7 console on your own computer: the API, the console, and a browser tab.

    python start_aegis.py                 # the scripted model: every run gives the chapter's results
    python start_aegis.py --model gemma   # Gemma, if Ollama is running here with gemma4:e4b

Run it from a clone of the repository, so Aegis reads the lab's data and config. Press Ctrl+C to stop.
"""
import argparse
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
API_PORT, UI_PORT = 8002, 8505


def up(url):
    try:
        urllib.request.urlopen(url, timeout=2)
        return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description="Start the Aegis API and console.")
    parser.add_argument("--model", choices=["scripted", "gemma"], default="scripted")
    parser.add_argument("--no-browser", action="store_true", help="don't open a browser tab")
    args = parser.parse_args()
    env = dict(os.environ, AEGIS_WORKFLOW_ENGINE="langgraph", AEGIS_ADAPTER_MODEL=args.model,
               AEGIS_TRIAGE_HANDLER="aegis_ch6_adapter:triage",          # the real Triage and Investigation
               AEGIS_INVESTIGATION_HANDLER="aegis_ch6_adapter:investigate",
               AEGIS_API_URL=f"http://127.0.0.1:{API_PORT}")
    api = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.api:app", "--host", "127.0.0.1",
                            "--port", str(API_PORT)], cwd=HERE, env=env,
                           stdout=open(HERE / "api.log", "w"), stderr=subprocess.STDOUT)
    for _ in range(30):
        if up(f"http://127.0.0.1:{API_PORT}/docs") or api.poll() is not None:
            break
        time.sleep(1)
    ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app/ui.py", "--server.port", str(UI_PORT),
                           "--server.address", "localhost", "--server.headless", "true",
                           "--browser.gatherUsageStats", "false"], cwd=HERE, env=env)
    for _ in range(30):
        if up(f"http://localhost:{UI_PORT}/_stcore/health"):
            break
        time.sleep(1)
    print(f"Aegis is running at http://localhost:{UI_PORT} ({args.model} model). Press Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(f"http://localhost:{UI_PORT}")
    try:
        ui.wait()
    except KeyboardInterrupt:
        pass
    finally:
        for proc in (ui, api):
            proc.terminate()


if __name__ == "__main__":
    main()
