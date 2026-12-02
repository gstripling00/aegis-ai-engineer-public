"""Make Chapter 7's intake demo finish whatever the extractor returns (live Gemma or offline).

Step 7.6b answers each question the intake asks, not just the first. The Step 7.10 check that
HD-2207 asked exactly one question holds only for the offline extractor, so it's graded only then;
a check that holds for any extractor takes its place.
"""
import json
from pathlib import Path

NB = Path(__file__).resolve().parents[1] / "notebooks" / "part1_one_agent.ipynb"

OLD_76B = '''intake_graph.invoke(Command(resume={"from": "user:userid122", "value": "no"}), config)
done = intake_graph.get_state(config).values'''
NEW_76B = '''USER_TAPS = {"user_initiated": "no", "password_exposed": "no"}   # what userid122 taps in the help-desk app
while intake_graph.get_state(config).next:          # one closed question at a time, until the intake is done
    question = intake_graph.get_state(config).tasks[0].interrupts[0].value
    print("asked:", question["question"], "->", USER_TAPS[question["slot"]])
    intake_graph.invoke(Command(resume={"from": "user:userid122", "value": USER_TAPS[question["slot"]]}), config)
done = intake_graph.get_state(config).values'''

OLD_T = '''    "ask: HD-2207 asked exactly one question": hd2207["asked"] == ["password_exposed"],\n'''
NEW_T = '''    "ask: HD-2207 never asks what the report or a system answered": all(
        hd2207["values"][s]["source"] == "user:userid122" for s in hd2207["asked"]),\n'''
OLD_G = '''if isinstance(local_model, ScriptedModel):          # a judgment call, so only the scripted model is graded\n'''
NEW_G = '''if EXTRACT_BACKEND == "offline":                    # the offline extractor reads "didn't ask for" as a no
    checks["ask: HD-2207 asked exactly one question (offline extractor)"] = hd2207["asked"] == ["password_exposed"]
''' + OLD_G

nb = json.loads(NB.read_text(encoding="utf-8"))
changed = 0
for c in nb["cells"]:
    s = "".join(c["source"])
    if s.startswith("# --- Step 7.6b") and OLD_76B in s:
        s, changed = s.replace(OLD_76B, NEW_76B), changed + 1
    if s.startswith("# --- Step 7.10") and OLD_T in s:
        s, changed = s.replace(OLD_T, NEW_T).replace(OLD_G, NEW_G, 1), changed + 1
    c["source"] = s.splitlines(keepends=True)
NB.write_text(json.dumps(nb, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"patched {changed} cells" if changed else "already patched")
