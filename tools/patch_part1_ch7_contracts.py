#!/usr/bin/env python3
"""Chapter 7 strategy review, Dec 1 2026: plan contract, intake input contract on expiry, recovery tests.

Usage: python3 tools/patch_part1_ch7_contracts.py [notebooks/part1_one_agent.ipynb]

Edits the Part I notebook in place, then rerun tools/make_chapter_labs.py. Every replacement must
match exactly once, so a second run fails loudly instead of patching twice.
"""
import json
import sys
import uuid

PATH = sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb"
nb = json.load(open(PATH, encoding="utf-8"))


def cell(prefix):
    hits = [c for c in nb["cells"] if "".join(c["source"]).startswith(prefix)]
    assert len(hits) == 1, (prefix, len(hits))
    return hits[0]


def edit(prefix, old, new):
    c = cell(prefix)
    src = "".join(c["source"])
    assert src.count(old) == 1, (prefix, old[:60], src.count(old))
    c["source"] = src.replace(old, new).splitlines(keepends=True)


def insert_after(prefix, cells):
    c = cell(prefix)
    i = nb["cells"].index(c)
    for k, (kind, text) in enumerate(cells, 1):
        new = {"cell_type": kind, "id": uuid.uuid4().hex[:8], "metadata": {}, "source": text.splitlines(keepends=True)}
        if kind == "code":
            new.update(outputs=[], execution_count=None)
        nb["cells"].insert(i + k, new)


# ---------------------------------------------------------------- the plan contract (Step 7.1)
S71 = "# --- Step 7.1:"
edit(S71, '''class PlanStep(Contract):
    kind: Literal["tool", "ask", "decide"]
    target: str                     # a tool name, a person to ask, or "model"
    why: str
''', '''class PlanStep(Contract):
    kind: Literal["tool", "ask", "decide"]
    target: str                     # a tool name, a person to ask, or "model"
    why: str
    step_id: str = ""               # stable ID, so a revised plan can be compared with the approved one
    depends_on: list[str] = []      # step IDs that must run first
    required: bool = True           # a required step can be moved, never dropped
    on_failure: Literal["retry_then_person", "skip"] = "retry_then_person"
''')
edit(S71, '''def plan_from_skill(skill, allowed) -> Plan:''', '''STEP_DEPENDENCIES = {   # reviewed with the skill: what must run before what
    "retrieve_playbook": ["get_user_context", "search_auth_logs", "recall_incidents"],
}

def plan_from_skill(skill, allowed) -> Plan:''')
edit(S71, '''    steps.append(PlanStep(kind="decide", target="model", why="Judge the evidence; propose a decision."))
    return Plan(source=f"{skill.name}@{skill.version}", steps=steps)''', '''    ids = {s.target: f"s{i}" for i, s in enumerate(steps, 1)}
    steps = [s.model_copy(update={"step_id": ids[s.target],
                                  "depends_on": [ids[d] for d in STEP_DEPENDENCIES.get(s.target, []) if d in ids]})
             for s in steps]
    steps.append(PlanStep(kind="decide", target="model", why="Judge the evidence; propose a decision.",
                          step_id="decide", depends_on=[s.step_id for s in steps if s.required]))
    return Plan(source=f"{skill.name}@{skill.version}", steps=steps)''')
edit(S71, '''for n, step in enumerate(PLAN.steps, 1):
    print(f"  {n}. {step.kind:6} {step.target:18} {step.why[:60]}")''', '''for step in PLAN.steps:
    print(f"  {step.step_id:7} {step.kind:6} {step.target:18} after {', '.join(step.depends_on) or '-'}")''')

# ---------------------------------------------------------------- checking a revised plan (new Step 7.2b)
insert_after("# --- Step 7.2:", [("markdown", """## Step 7.2b: Check a revised plan against the approved one

The approved skill says what Investigation may and must do; a plan says how it does that for one incident; a replan changes the how. Reordering isn't automatically harmless, so the harness checks every revised plan before running it. A revision may move permitted steps, but it can't add a tool the skill doesn't name, drop a required step, change what a step does, or run a step before the steps it depends on."""),
("code", r'''# --- Step 7.2b: the plan contract, enforced ---
def validate_plan(plan: Plan, approved: Plan) -> Plan:
    """Accept a revised plan only if it stays inside the approved one."""
    by_id = {s.step_id: s for s in approved.steps}
    tools = {s.target for s in approved.steps if s.kind == "tool"}
    present = {s.step_id for s in plan.steps}
    for s in approved.steps:
        if s.required and s.step_id not in present:
            raise ValueError(f"The plan drops required step {s.step_id} ({s.target})")
    seen = set()
    for s in plan.steps:
        if s.kind == "tool" and s.target not in tools:
            raise ValueError(f"{s.target} is not in the approved skill")
        if s.step_id in by_id and by_id[s.step_id].target != s.target:
            raise ValueError(f"Step {s.step_id} changed what it does")
        needs = by_id[s.step_id].depends_on if s.step_id in by_id else s.depends_on   # the approved order wins
        early = [d for d in needs if d not in seen]
        if early:
            raise ValueError(f"{s.step_id} ({s.target}) would run before {', '.join(early)}")
        seen.add(s.step_id)
    if plan.steps[-1].kind != "decide":
        raise ValueError("The plan must end with the decision")
    return plan

by_target = {s.target: s for s in PLAN.steps}
REVISIONS = {
    "swap the first two evidence steps": Plan(source=PLAN.source,
        steps=[PLAN.steps[1], PLAN.steps[0], *PLAN.steps[2:]]),
    "add a tool the skill doesn't name": Plan(source=PLAN.source,
        steps=[*PLAN.steps[:-1], PlanStep(kind="tool", target="disable_account", why="act early",
                                          step_id="s9"), PLAN.steps[-1]]),
    "drop a required step": Plan(source=PLAN.source,
        steps=[s for s in PLAN.steps if s.target != "recall_incidents"]),
    "look up policy before the evidence": Plan(source=PLAN.source,
        steps=[by_target["retrieve_playbook"], *[s for s in PLAN.steps if s.target != "retrieve_playbook"]]),
}
PLAN_CHECKS = {}
for name, revised in REVISIONS.items():
    try:
        validate_plan(revised, PLAN)
        PLAN_CHECKS[name] = "accepted"
    except ValueError as err:
        PLAN_CHECKS[name] = f"refused: {err}"
    print(f"{name:36} {PLAN_CHECKS[name]}")''')])

# ---------------------------------------------------------------- the intake's input contract (Steps 7.4, 7.6)
S74 = "# --- Step 7.4"
edit(S74, '''    alert: dict | None     # set once the intake is READY
''', '''    alert: dict | None     # set once the intake meets the alert's input contract
    route: str             # "", "triage", or "analyst"
''')
edit(S74, '''print([s.name for s in MFA_REPORT_SLOTS])''', '''REQUIRED_FOR_ALERT = ["source_ip", "attempt_at", "device_known"]   # the alert's input contract: systems only
print([s.name for s in MFA_REPORT_SLOTS])''')

S76 = "# --- Step 7.6:"
edit(S76, '''def next_slot(state):
    values = {k: v["value"] for k, v in state["values"].items()}
    for slot in MFA_REPORT_SLOTS:
        people = [s for s in slot.sources if s in ("user", "analyst")]
        if slot.name in values or not people:
            continue
        if any(values.get(k) == v for k, v in slot.skip_if.items()):
            continue
        if any(values.get(k) != v for k, v in slot.ask_if.items()):
            continue
        return slot, people[0]
    return None, None''', '''def open_slots(state):
    """Slots a person still needs to answer, in order."""
    values = {k: v["value"] for k, v in state["values"].items()}
    for slot in MFA_REPORT_SLOTS:
        people = [s for s in slot.sources if s in ("user", "analyst")]
        if slot.name in values or not people:
            continue
        if any(values.get(k) == v for k, v in slot.skip_if.items()):
            continue
        if any(values.get(k) != v for k, v in slot.ask_if.items()):
            continue
        yield slot, people[0]

def next_slot(state):
    return next(open_slots(state), (None, None))''')
edit(S76, '''    request = {"slot": slot.name, "to": expected, "question": slot.question.format(**fields),
               "choices": slot.choices}''', '''    request = {"question_id": f"{report.report_id}:{slot.name}", "slot": slot.name, "to": expected,
               "question": slot.question.format(**{"attempt_at": "the time of the prompt", **fields}),
               "choices": slot.choices}''')   # no system record yet: say so plainly instead of failing
edit(S76, '''def to_alert(state: IntakeState) -> dict:
    report = HelpDeskReport.model_validate(state["report"])
    v = {k: x["value"] for k, x in state["values"].items()}
    alert = Alert(alert_id="ALT-" + report.report_id, user_id=report.user_id, source_ip=v["source_ip"],
                  failed_attempts=1, successful_attempts=0, device_known=v["device_known"] == "True")
    return {"alert": alert.model_dump(),
            "trail": state["trail"] + [{"event": "ready", "asked": state["asked"]}]}''', '''def to_alert(state: IntakeState) -> dict:
    """Triage gets an alert only when the input contract is met; otherwise a person decides."""
    report = HelpDeskReport.model_validate(state["report"])
    v = {k: x["value"] for k, x in state["values"].items()}
    missing = [name for name in REQUIRED_FOR_ALERT if name not in v]
    if missing:                                   # a timeout never bypasses the contract
        return {"alert": None, "route": "analyst",
                "trail": state["trail"] + [{"event": "to_analyst", "missing": missing, "status": state["status"]}]}
    alert = Alert(alert_id="ALT-" + report.report_id, user_id=report.user_id, source_ip=v["source_ip"],
                  failed_attempts=1, successful_attempts=0, device_known=v["device_known"] == "True")
    unresolved = [slot.name for slot, _ in open_slots(state)]   # questions nobody answered, kept visible
    return {"alert": alert.model_dump(), "route": "triage",
            "trail": state["trail"] + [{"event": "ready", "asked": state["asked"], "unresolved": unresolved}]}''')
edit(S76, '''    return {"report": report.model_dump(), "values": {}, "asked": [], "status": "COLLECTING",
            "trail": [], "alert": None}''', '''    return {"report": report.model_dump(), "values": {}, "asked": [], "status": "COLLECTING",
            "trail": [], "alert": None, "route": ""}''')

# ---------------------------------------------------------------- expiry routing (Step 7.8)
edit("## Step 7.8", "## Step 7.8: Expire, then hand off to Triage", "## Step 7.8: Expire, then route by the input contract")
edit("## Step 7.8", "HD-2209 never gets an answer. A scheduler expires it, and the intake finishes with what it has.",
     "HD-2209 never gets an answer. A scheduler expires it, and the intake finishes with what it has. A timeout never "
     "bypasses the alert's input contract: HD-2209 still has every required field, because they come from the identity "
     "provider, so it goes to Triage with its unanswered questions listed. HD-2210 comes from an account the identity "
     "provider has no record for, so when it expires it goes to an analyst instead, and Triage never sees it.")
S78 = "# --- Step 7.8"
edit(S78, '''print("HD-2209:", intake_graph.get_state(config3).values["status"],''', '''fourth = HelpDeskReport(report_id="HD-2210", user_id="userid999", received_at=RECEIVED,
                        text="Strange prompt on my phone.")
config4 = {"configurable": {"thread_id": fourth.report_id}}
intake_graph.invoke(new_intake(fourth), config4)
intake_graph.update_state(config4, {"status": "EXPIRED"}, as_node="ask")
intake_graph.invoke(None, config4)
v4 = intake_graph.get_state(config4).values
print("HD-2209 route:", intake_graph.get_state(config3).values["route"], "|",
      intake_graph.get_state(config3).values["trail"][-1])
print("HD-2210 route:", v4["route"], "|", v4["trail"][-1])
print("HD-2209:", intake_graph.get_state(config3).values["status"],''')

# ---------------------------------------------------------------- recovery (new Step 7.8b)
insert_after(S78, [("markdown", """## Step 7.8b: Recover from duplicates, late answers, restarts, and races

People answer twice, answer after a deadline, and answer while the service restarts. The service's resume endpoint is the control. It resumes a run only if the exact question the answer names is still open, and it handles one resume at a time. Every question carries a `question_id` for this check."""),
("code", r'''# --- Step 7.8b: the resume gate (Listing 7.12) ---
import threading
ANSWER_LOCK = threading.Lock()

def open_question(graph, config):
    asks = [i.value for task in graph.get_state(config).tasks for i in task.interrupts]
    return asks[0] if asks else None

def submit_answer(graph, thread_id, question_id, answer):
    """The resume endpoint: only an open question, only one answer at a time."""
    config = {"configurable": {"thread_id": thread_id}}
    with ANSWER_LOCK:
        if graph.get_state(config).values.get("status") == "EXPIRED":
            raise PermissionError("The intake expired; its questions are closed")
        question = open_question(graph, config)
        if question is None or question.get("question_id") != question_id:
            raise PermissionError("No open question with that ID")
        graph.invoke(Command(resume=answer), config)
    return graph.get_state(config).values

recover = HelpDeskReport(report_id="HD-2211", user_id="userid122", received_at=RECEIVED,
                         text="Got a prompt this morning. Not sure what it was.")
cfg_recover = {"configurable": {"thread_id": recover.report_id}}
first_q = intake_graph.invoke(new_intake(recover), cfg_recover)["__interrupt__"][0].value

# A restart: a new process opens its own connection and compiles the graph again.
restarted = intake.compile(checkpointer=SqliteSaver(sqlite3.connect(LAB_DB, check_same_thread=False)))
still_open = open_question(restarted, cfg_recover)
restart_ok = still_open is not None and still_open["question_id"] == first_q["question_id"]
print("after a restart, still open:", still_open["question_id"] if still_open else None)

race = []
def answer_once():
    try:
        submit_answer(restarted, recover.report_id, first_q["question_id"], {"from": "user:userid122", "value": "no"})
        race.append("accepted")
    except PermissionError as err:
        race.append(f"refused: {err}")
threads = [threading.Thread(target=answer_once) for _ in range(2)]
for t in threads:
    t.start()
for t in threads:
    t.join()
print("two answers at once:", sorted(race))

try:
    submit_answer(restarted, recover.report_id, first_q["question_id"], {"from": "user:userid122", "value": "no"})
    duplicate = "accepted"
except PermissionError as err:
    duplicate = f"refused: {err}"
print("the same answer again:", duplicate)

late = HelpDeskReport(report_id="HD-2212", user_id="userid122", received_at=RECEIVED, text="Prompt?")
cfg_late = {"configurable": {"thread_id": late.report_id}}
late_q = intake_graph.invoke(new_intake(late), cfg_late)["__interrupt__"][0].value
intake_graph.update_state(cfg_late, {"status": "EXPIRED"}, as_node="ask")
try:
    submit_answer(intake_graph, late.report_id, late_q["question_id"], {"from": "user:userid122", "value": "no"})
    after_expiry = "accepted"
except PermissionError as err:
    after_expiry = f"refused: {err}"
print("an answer after expiry:", after_expiry)''')])

# ---------------------------------------------------------------- tests (Step 7.10)
edit("# --- Step 7.10", '''    "expiry: HD-2209 finished with what it had": intake_graph.get_state(config3).values["status"] == "EXPIRED",''',
     '''    "expiry: HD-2209 finished with what it had": intake_graph.get_state(config3).values["status"] == "EXPIRED",
    "expiry: HD-2209 met the input contract and went to Triage": intake_graph.get_state(config3).values["route"] == "triage",
    "expiry: an intake missing a required field goes to an analyst": v4["route"] == "analyst" and v4["alert"] is None,
    "recovery: the open question survives a restart": restart_ok,
    "recovery: two answers at once, exactly one accepted": race.count("accepted") == 1,
    "recovery: a duplicate answer is refused": duplicate.startswith("refused"),
    "recovery: an answer after expiry is refused": after_expiry.startswith("refused") and "expired" in after_expiry,''')
edit("# --- Step 7.10", '''    "plan: a fact with no approved source is refused":''', '''    "plan contract: a valid reorder is accepted": PLAN_CHECKS["swap the first two evidence steps"] == "accepted",
    "plan contract: a tool outside the skill is refused": PLAN_CHECKS["add a tool the skill doesn't name"].startswith("refused"),
    "plan contract: a required step can't be dropped": PLAN_CHECKS["drop a required step"].startswith("refused"),
    "plan contract: no step runs before its dependency": PLAN_CHECKS["look up policy before the evidence"].startswith("refused"),
    "plan: a fact with no approved source is refused":''')

open(PATH, "w", encoding="utf-8").write(json.dumps(nb, indent=2, ensure_ascii=False) + "\n")
print("patched", PATH)
