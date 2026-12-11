"""Start Aegis's Chapter 7 UI on your own computer: the API, the UI, and a browser tab.

    python start_aegis.py                 # the scripted model: every run gives the chapter's results
    python start_aegis.py --model gemma   # Gemma, if Ollama is running here with gemma4:e4b

Press Ctrl+C in this window to stop both programs.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

HERE = Path(__file__).resolve().parent
API, UI = "http://127.0.0.1:8000", "http://localhost:8501"


def up(url):
    try:
        urllib.request.urlopen(url, timeout=2)
        return True
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description="Start the Aegis API and UI.")
    parser.add_argument("--model", choices=["scripted", "gemma"], default="scripted")
    parser.add_argument("--no-browser", action="store_true", help="don't open a browser tab")
    args = parser.parse_args()

    env = dict(os.environ, AEGIS_UI_MODEL=args.model)
    settings = HERE / "aegis_settings.json"          # written by the notebook: where Aegis reads its files
    if settings.exists():
        for name, value in json.loads(settings.read_text()).items():
            env.setdefault(name, value)               # a variable you set yourself wins

    if up(f"{API}/health") or up(f"{UI}/_stcore/health"):
        sys.exit("Something is already using port 8000 or 8501. Stop it (or close the other window) and try again.")

    log = open(HERE / "api.log", "w")
    api = subprocess.Popen([sys.executable, "-m", "uvicorn", "aegis_api:app", "--host", "127.0.0.1",
                            "--port", "8000"], cwd=HERE, env=env, stdout=log, stderr=subprocess.STDOUT)
    print("Starting the Aegis API (it loads Aegis, about ten seconds)...")
    for _ in range(90):
        if api.poll() is not None:
            sys.exit(f"The API stopped. Read {HERE / 'api.log'}.")
        try:
            with urllib.request.urlopen(f"{API}/health", timeout=2) as response:
                health = json.loads(response.read())
            if health["ready"] or health["error"]:
                break
        except OSError:
            pass
        time.sleep(1)
    else:
        api.terminate()
        sys.exit(f"The API didn't load within 90 seconds. Read {HERE / 'api.log'}.")
    if health["error"]:
        api.terminate()
        sys.exit(f"The API couldn't load Aegis: {health['error']}")
    print(f"API ready ({health['mode']} model).")

    ui = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "aegis_ui.py", "--server.port", "8501",
                           "--server.address", "localhost", "--server.headless", "true",
                           "--browser.gatherUsageStats", "false"], cwd=HERE, env=env)
    for _ in range(30):
        if up(f"{UI}/_stcore/health"):
            break
        time.sleep(1)
    print(f"\nAegis is running at {UI}\nPress Ctrl+C here to stop it.\n")
    if not args.no_browser:
        webbrowser.open(UI)
    try:
        while api.poll() is None and ui.poll() is None:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for proc in (ui, api):
            proc.terminate()
        print("Stopped.")


if __name__ == "__main__":
    main()
