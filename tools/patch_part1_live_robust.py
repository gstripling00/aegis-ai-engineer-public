#!/usr/bin/env python3
"""Chapter 6 lab: keep going when a live model's run doesn't complete.

With Gemma, a Triage run can end REJECTED_OR_FAILED (for example, a decision that cites an
unknown evidence ID). Step 6.8 then called run_investigation() and raised "Triage has not
completed", and the release gate depended on the live runs. Now Step 6.8 reports the outcome
and moves on, and the release gate runs its graph checks on the scripted model, as CI would.
Usage: python3 tools/patch_part1_live_robust.py [notebooks/part1_one_agent.ipynb]
"""
import sys
import nbformat as nbf
PATH = sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb"
nb = nbf.read(PATH, as_version=4)
if any("ci_alerts" in c.source for c in nb.cells):
    sys.exit("already patched")

def sub(prefix, old, new):
    cs = [c for c in nb.cells if c.source.startswith(prefix)]
    assert len(cs) == 1 and cs[0].source.count(old) == 1, (prefix, old[:60])
    cs[0].source = cs[0].source.replace(old, new)

sub("# --- Step 6.8",
    'if load_incident(db, "ALT-1005", reader)[0] is None:    # rerun-safe: run once per runtime\n'
    '    run_triage(alt_1005)                              # Chapter 5\'s entry points; the graph comes in Step 6.9\n'
    '    run_investigation("ALT-1005")\n',
    'if load_incident(db, "ALT-1005", reader)[0] is None:    # rerun-safe: run once per runtime\n'
    '    triage_run = run_triage(alt_1005)                 # Chapter 5\'s entry points; the graph comes in Step 6.9\n'
    '    print("Triage:", triage_run.outcome, triage_run.decision.status if triage_run.decision else "-")\n'
    '    if triage_run.outcome == "COMPLETED":             # a live model\'s run can be rejected; never assume\n'
    '        run_investigation("ALT-1005")\n')
sub("# --- Step 6.8",
    '    print("Investigation did not run for ALT-1005; check its Triage result.")',
    '    triage_stage = record.stages.get("triage")\n'
    '    print("No Investigation decision for ALT-1005. Triage outcome:",\n'
    '          triage_stage.outcome if triage_stage else "-",\n'
    '          "| with a live model a rejected run is expected now and then; the release gate in "\n'
    '          "Step 6.12 checks the citation rule on the scripted model.")')

sub("# --- Step 6.12",
    'cfg_1003 = {"configurable": {"thread_id": "ALT-1003"}}\n'
    'cfg_1004 = {"configurable": {"thread_id": "ALT-1004"}}\n',
    '# The gate checks the graph on the scripted model, as CI would; Step 6.9\'s live runs are demos.\n'
    'ci_alerts = [a.model_copy(update={"alert_id": a.alert_id + "-CI"}) for a in (alt_1003, alt_1004)]\n'
    'live_model, local_model = local_model, ScriptedModelV6()\n'
    'try:\n'
    '    for a in ci_alerts:\n'
    '        run_alert(a)\n'
    'finally:\n'
    '    local_model = live_model\n'
    'cfg_1003 = {"configurable": {"thread_id": "ALT-1003-CI"}}\n'
    'cfg_1004 = {"configurable": {"thread_id": "ALT-1004-CI"}}\n'
    'record, _ = load_incident(db, "ALT-1005", reader)        # Step 6.8\'s incident, for the citation checks\n')
sub("# --- Step 6.12",
    'if isinstance(local_model, ScriptedModel) and EMBED_BACKEND == "hashing":\n    assert all(checks.values()), "a check failed"',
    'if EMBED_BACKEND == "hashing":                      # the floor of 49 is for the hashing embedder\n    assert all(checks.values()), "a check failed"')
sub("## Step 6.12",
    "The remaining checks cover the ingestion job, the incident path, the agentic loop, and the graph.",
    "The remaining checks cover the ingestion job, the incident path, the agentic loop, and the graph. "
    "The graph checks run two copies of Step 6.9's alerts on the scripted model, so the gate gives the same "
    "answer whether or not Gemma is running. That's how CI works: the live runs are demos, and the gate "
    "tests the harness, not the model's judgment.")
nbf.validate(nb); nbf.write(nb, PATH); print("patched", PATH)
