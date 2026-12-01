#!/usr/bin/env python3
"""Make Chapter 6 (and 7) lab cells safe to run twice.

Rerunning a cell that wraps an earlier function (`_chapter5_x = x; def x(...)`) used to wrap the
wrapper, which recursed forever. Rerunning a cell that creates a demo incident used to fail with
"Incident exists". Usage: python3 tools/patch_part1_rerun_safe.py [notebooks/part1_one_agent.ipynb]
"""
import re, sys
import nbformat as nbf
PATH = sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb"
nb = nbf.read(PATH, as_version=4)
if any("rerun-safe" in c.source for c in nb.cells):
    sys.exit("already patched")
n = 0
for c in nb.cells:
    if c.cell_type != "code":
        continue
    def keep_first(m):
        global n; n += 1
        return f'{m.group(1)} = globals().get("{m.group(1)}", {m.group(2)})   # rerun-safe: keep the earlier chapter\'s original'
    c.source = re.sub(r'^(_chapter\d_\w+) = (\w+)$', keep_first, c.source, flags=re.M)

def sub(prefix, old, new):
    cs = [c for c in nb.cells if c.source.startswith(prefix)]
    assert len(cs) == 1 and cs[0].source.count(old) == 1, (prefix, old[:50])
    cs[0].source = cs[0].source.replace(old, new)

sub("# --- Step 6.8", 'run_triage(alt_1005)                              # Chapter 5\'s entry points; the graph comes in Step 6.9\nrun_investigation("ALT-1005")',
    'if load_incident(db, "ALT-1005", reader)[0] is None:    # rerun-safe: run once per runtime\n'
    '    run_triage(alt_1005)                              # Chapter 5\'s entry points; the graph comes in Step 6.9\n'
    '    run_investigation("ALT-1005")\n'
    'else:\n'
    '    print("ALT-1005 already ran in this runtime; checking the stored result.")')
sub("# --- Step 6.9", '''def run_alert(alert):
    config = {"configurable": {"thread_id": alert.alert_id}}
    graph.invoke({"incident_id": alert.alert_id, "alert": alert.model_dump(),
                  "triage": None, "investigation": None}, config)''',
'''def run_alert(alert):
    config = {"configurable": {"thread_id": alert.alert_id}}
    if not graph.get_state(config).values:          # rerun-safe: a finished thread is read back, not rerun
        graph.invoke({"incident_id": alert.alert_id, "alert": alert.model_dump(),
                      "triage": None, "investigation": None}, config)''')
nbf.validate(nb); nbf.write(nb, PATH)
print(f"patched {PATH}: {n} wrappers made rerun-safe")
