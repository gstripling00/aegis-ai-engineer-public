#!/usr/bin/env python3
"""Append Chapter 7 (planning and asking: ReAct, plan-and-execute, replanning, slots, self-checks) to the Part I notebook.

Usage: python3 make_lab_7.py <part1_one_agent.ipynb> <repo root> <out.ipynb>

Nothing above Chapter 7 is edited. The approved hash for triage@5.0.0, which adds the
claim-trust rule, is computed here from the repo's file. Without Ollama, a deterministic
extractor stands in for the model that reads the report, so every cell still runs.
"""
import hashlib
import sys
from pathlib import Path

import nbformat as nbf

src, repo, out = sys.argv[1], Path(sys.argv[2]), sys.argv[3]
nb = nbf.read(src, as_version=4)
assert any(c.source.startswith("# Chapter 6") for c in nb.cells), "Append Chapter 6 first"
assert not any(c.source.startswith("# Chapter 7") for c in nb.cells), "Chapter 7 is already in this notebook"

TRIAGE4 = hashlib.sha256((repo / "config/instructions/triage-5.0.0.md").read_bytes()).hexdigest()

cells = []
md = lambda t: cells.append(nbf.v4.new_markdown_cell(t))
code = lambda t: cells.append(nbf.v4.new_code_cell(t.replace("{{TRIAGE4}}", TRIAGE4)))

md("""# Chapter 7: Planning and Asking: How One Agent Thinks Through a Task

The same model behaves differently depending on the loop you put it in. Triage has been a ReAct agent since Chapter 2: think, call a tool, look at the result, repeat. This chapter names that pattern and compares it with the alternatives on one agent, Investigation. You turn its skill into a written plan the harness executes (plan-and-execute), revise the plan when a step fails and record that you did (replanning), and plan for facts no system holds, which become questions for a person. The middle of the chapter builds that asking step: an intake that turns a user's report into an alert, asks one closed question at a time, and enforces one trust rule: a user's claim can raise risk, but it can't close an alert. Last, a self-check: a rejected decision gets one repair, with the reason, and then goes to a person.

All data is synthetic, and the identity provider is the same sign-in log Triage reads. Run Chapters 5 and 6 first.""")

code(r'''# --- Checkpoint: Chapter 7 builds on Chapters 5 and 6 ---
from langgraph.types import interrupt, Command

REQUIRED = ["Contract", "Alert", "Observation", "State", "Decision", "run_persisted", "run_investigation",
            "validate_final", "graph_db", "MODEL", "DB", "WRITER", "TRIAGE_TOOLS", "TRIAGE_CONFIG",
            "OLLAMA_URL", "AEGIS_MODEL", "ollama_has", "fetch_csv", "LOGIN_FIELDS", "ScriptedModelV6",
            "local_model", "build_prompt", "run_agent", "execute_tool", "assemble_context", "Proposal", "reader", "INVESTIGATION_SKILL", "INVESTIGATION_INSTRUCTIONS", "INVESTIGATION_TOOLS", "load_incident", "run_triage", "ScriptedModel",  "config_id", "TRIAGE_SKILL", "ALLOWED", "load_instructions",
            "check_rules_for", "StateGraph", "SqliteSaver", "raises"]
missing = [name for name in REQUIRED if name not in globals()]
if missing:
    raise RuntimeError(f"Run Chapters 5 and 6 first. Missing: {missing}")
print("Chapters 5 and 6 are loaded. Continue with Chapter 7.")''')

# ---------------------------------------------------------------- 7.1
md("""## Step 7.1: One agent, two loops: ReAct and plan-and-execute

Investigation has run as a ReAct agent: each turn, the model chooses the next tool or decides. In plan-and-execute, the plan is written before any tool runs, and the harness executes it. Here the plan comes from the approved skill's numbered procedure (Listing 7.1), so it is reviewed like code; the model's only job is the judgment at the end.

Both loops start from the same Triage handoff for ALT-1701 and run without persisting, so you can compare them on the same evidence: model calls, tool calls, an estimate of tokens (characters divided by three, Chapter 4's conservative count), and the decision. Fewer model calls is the plan's advantage; its cost is that it can't adapt when a result suggests a different next step.""")
code(r'''# --- Step 7.1: one alert, two loops (Listings 7.1 and 7.2) ---
import copy, re

class PlanStep(Contract):
    kind: Literal["tool", "ask", "decide"]
    target: str                     # a tool name, a person to ask, or "model"
    why: str

class Plan(Contract):
    source: str
    steps: list[PlanStep] = Field(min_length=1, max_length=12)

def plan_from_skill(skill, allowed) -> Plan:
    """Listing 7.1: the skill's numbered procedure, as steps the harness can execute."""
    procedure = skill.body.split("## Procedure", 1)[1].split("\n## ", 1)[0]
    steps = []
    for line in procedure.splitlines():
        found = re.match(r"\s*\d+\.\s+(.*)", line)
        tools = [t for t in re.findall(r"\b[a-z_]+\b", found.group(1)) if t in allowed] if found else []
        if tools:
            steps.append(PlanStep(kind="tool", target=tools[0], why=found.group(1)[:100]))
    steps.append(PlanStep(kind="decide", target="model", why="Judge the evidence; propose a decision."))
    return Plan(source=f"{skill.name}@{skill.version}", steps=steps)

def run_plan(state, plan, model, instructions, tools, retries=1):
    """Listing 7.2: execute the plan; the model decides only at the end."""
    for i, step in enumerate(plan.steps):
        if step.kind == "ask":
            state.events.append({"type": "WAITING", "ask": step.target, "why": step.why})
            state.outcome = "WAITING_FOR_HUMAN"
            return state
        if step.kind == "decide":
            return run_agent(state, model, instructions, DB, reader, tools, max_tool_calls=0)
        for attempt in range(retries + 1):
            try:
                state.observations.append(execute_tool(step.target, state, DB, reader, tools))
                break
            except (OSError, ValueError, KeyError) as err:
                if attempt < retries:                                   # revise: try once more
                    state.events.append({"type": "PLAN_REVISED", "step": step.target, "change": "retry",
                                         "error": type(err).__name__})
                    continue
                skipped = [s.target for s in plan.steps[i + 1:] if s.kind == "tool"]
                state.events.append({"type": "PLAN_REVISED", "step": step.target, "change": "hand to a person",
                                     "error": type(err).__name__, "skipped": skipped})
                state.outcome = "WAITING_FOR_HUMAN"                     # never decide on a partial plan
                return state
    return state

class CountingModel:
    """Counts model calls and estimates tokens, so the two loops can be compared."""
    def __init__(self, inner):
        self.inner, self.calls, self.chars = inner, 0, 0
    def __call__(self, instructions, context):
        self.calls += 1
        self.chars += len(instructions) + len(json.dumps(context))
        return self.inner(instructions, context)

def investigation_start(alert):
    """Triage runs and persists as usual; Investigation's starting state is built from the record."""
    run_triage(alert)
    record, _ = load_incident(DB, alert.alert_id, reader)
    observations = [o.model_copy(deep=True) for o in record.observations if o.tool in {"ip_lookup", "login_history"}]
    triage = record.stages["triage"].decision
    observations.append(Observation(observation_id="handoff-" + uuid4().hex, tool="triage_handoff",
                                    content=triage.model_dump() if triage else {}))
    return State(record.alert.model_copy(deep=True), "investigation", observations)

alt_1701 = Alert(alert_id="ALT-1701", user_id="userid118", source_ip="198.51.100.4",
                 failed_attempts=2, successful_attempts=0, device_known=False)
start = investigation_start(alt_1701)
PLAN = plan_from_skill(INVESTIGATION_SKILL, ALLOWED["investigation"])
print(PLAN.source)
for n, step in enumerate(PLAN.steps, 1):
    print(f"  {n}. {step.kind:6} {step.target:18} {step.why[:60]}")

react_model, plan_model = CountingModel(local_model), CountingModel(local_model)
react = run_agent(copy.deepcopy(start), react_model, INVESTIGATION_INSTRUCTIONS, DB, reader, INVESTIGATION_TOOLS)
planned = run_plan(copy.deepcopy(start), PLAN, plan_model, INVESTIGATION_INSTRUCTIONS, INVESTIGATION_TOOLS)
copied = len(start.observations)
LOOPS = pd.DataFrame([{"loop": name, "model calls": m.calls, "tool calls": len(r.observations) - copied,
                       "est. tokens": m.chars // 3, "outcome": r.outcome,
                       "decision": r.decision.status if r.decision else "-"}
                      for name, m, r in (("ReAct", react_model, react), ("plan-and-execute", plan_model, planned))])
display(LOOPS.set_index("loop"))''')

# ---------------------------------------------------------------- 7.2
md("""## Step 7.2: Replan when a step fails, and record it

Plans meet failures. The replanning policy here is code, and it is small on purpose: a failed step is retried once; if it fails again, the rest of the plan is replaced by a hand-off to a person, because a decision made on a partial plan looks exactly like one made on a full plan. Every revision is recorded as a `PLAN_REVISED` event, so the incident's history shows that the run degraded and how. In a persisted run, these events reach incident history through Chapter 5's checkpoint.

Two failures: the log search times out once, then the log search is down.""")
code(r'''# --- Step 7.2: a transient failure and a dead tool ---
attempts = {"n": 0}
def flaky_auth_logs(*args, **kwargs):
    attempts["n"] += 1
    if attempts["n"] == 1:
        raise OSError("log search timed out")
    return INVESTIGATION_TOOLS["search_auth_logs"](*args, **kwargs)

def dead_auth_logs(*args, **kwargs):
    raise OSError("log search unavailable")

retried = run_plan(copy.deepcopy(start), PLAN, local_model, INVESTIGATION_INSTRUCTIONS,
                   {**INVESTIGATION_TOOLS, "search_auth_logs": flaky_auth_logs})
degraded = run_plan(copy.deepcopy(start), PLAN, local_model, INVESTIGATION_INSTRUCTIONS,
                    {**INVESTIGATION_TOOLS, "search_auth_logs": dead_auth_logs})
for name, run in (("timed out once", retried), ("tool down", degraded)):
    print(f"{name:15} outcome {run.outcome:18} decision {run.decision.status if run.decision else '-'}")
    for event in run.events:
        if event["type"] == "PLAN_REVISED":
            print("   ", event)''')

# ---------------------------------------------------------------- 7.3
md("""## Step 7.3: Plan for facts no system holds

Before planning tools, decide where each fact may come from. `FACT_SOURCES` is that decision as reviewed configuration: a system first wherever one holds the fact, and a person only when none does. `plan_for()` (Listing 7.3) builds a plan from the facts a task needs: tool steps first, then one ask step per fact only a person knows, then the decision. A fact with no approved source stops planning, rather than letting a model guess where to look.

Investigation's facts all have a system. A user's report of an unexpected phone prompt doesn't: only the user knows whether they started the sign-in. That ask step is what the rest of this chapter builds, starting in Step 7.4.""")
code(r'''# --- Step 7.3: systems first, then people (Listing 7.3) ---
FACT_SOURCES = {   # where each fact may come from; reviewed like code
    "usual_country": "tool:get_user_context", "registered_devices": "tool:get_user_context",
    "recent_activity": "tool:search_auth_logs", "prior_incidents": "tool:recall_incidents",
    "applicable_policy": "tool:retrieve_playbook",
    "user_initiated": "ask:user", "password_exposed": "ask:user", "verified_by_analyst": "ask:analyst",
}

def plan_for(task: str, needs: list[str]) -> Plan:
    tool_steps, ask_steps = {}, []
    for fact in needs:
        if fact not in FACT_SOURCES:
            raise ValueError(f"No approved source for {fact}")
        kind, target = FACT_SOURCES[fact].split(":")
        if kind == "tool":
            tool_steps.setdefault(target, []).append(fact)
        else:
            ask_steps.append(PlanStep(kind="ask", target=target, why=f"No system holds {fact}."))
    steps = [PlanStep(kind="tool", target=t, why="fills " + ", ".join(f)) for t, f in tool_steps.items()]
    return Plan(source=task, steps=steps + ask_steps + [PlanStep(kind="decide", target="model", why="decide")])

INVESTIGATION_PLAN = plan_for("investigate ALT-1701", ["usual_country", "registered_devices", "recent_activity",
                                                       "prior_incidents", "applicable_policy"])
REPORT_PLAN = plan_for("user report HD-2207", ["recent_activity", "user_initiated", "password_exposed"])
for plan in (INVESTIGATION_PLAN, REPORT_PLAN):
    print(plan.source, "->", [f"{s.kind}:{s.target}" for s in plan.steps])
try:
    plan_for("user report", ["manager_approval"])
except ValueError as err:
    print("refused:", err)
waiting = run_plan(copy.deepcopy(start), REPORT_PLAN, local_model, INVESTIGATION_INSTRUCTIONS, INVESTIGATION_TOOLS)
print("the report plan stops at:", waiting.outcome, waiting.events[-1])''')

# ---------------------------------------------------------------- 7.4
md("""## Step 7.4: Define the slots

A slot is one fact the workflow needs, with the sources allowed to fill it. `choices` makes a question closed; `question` is a template a person wrote and a reviewer approved; `skip_if` and `ask_if` keep the conversation short. The report's ID, user, and time come from the help-desk system, which authenticated the user; only the text comes from the user, and it's capped and untrusted.

`IntakeState` is the slot-filling counterpart of Chapter 5's working state: what's filled, by whom, what's been asked, and where the run is.""")
code(r'''# --- Step 7.4: the report, the slots, and the intake state (Listing 7.4) ---
class HelpDeskReport(Contract):
    report_id: str
    user_id: str           # set by the help desk after sign-in
    received_at: int       # set by the help desk
    text: str = Field(max_length=500)  # the user's own words: untrusted

class Slot(Contract):
    name: str
    sources: list[Literal["report", "system", "user", "analyst"]]
    choices: list[str] | None = None   # closed answers only
    question: str | None = None        # a reviewed template
    skip_if: dict[str, str] = {}       # don't ask when these hold
    ask_if: dict[str, str] = {}        # ask only when these hold

ANSWERS = ["yes", "no", "not_sure"]
MFA_REPORT_SLOTS = [
    Slot(name="source_ip", sources=["system"]),
    Slot(name="attempt_at", sources=["system"]),
    Slot(name="device_known", sources=["system"]),
    Slot(name="user_initiated", sources=["report", "user"], choices=ANSWERS,
         question="Did you start a sign-in at {attempt_at}?"),
    Slot(name="password_exposed", sources=["user"], choices=ANSWERS,
         question="In the past week, did you type your password into a page you opened "
                  "from an email or message?",
         skip_if={"user_initiated": "yes"}),
    Slot(name="verified_by_analyst", sources=["analyst"], choices=["confirmed", "not_confirmed"],
         question="Call {user_id} at the number on file. Did they start the sign-in at {attempt_at}?",
         ask_if={"user_initiated": "yes"}),
]

class SlotValue(Contract):
    value: str
    source: str            # "report", "system", "user:<id>", "analyst:<id>"
    quote: str | None = None

class IntakeState(TypedDict):
    report: dict
    values: dict           # slot name -> SlotValue as a dict
    asked: list            # slots already put to a person
    status: str            # COLLECTING, WAITING_FOR_HUMAN, READY, EXPIRED
    trail: list            # what happened, in order
    alert: dict | None     # set once the intake is READY

print([s.name for s in MFA_REPORT_SLOTS])''')

# ---------------------------------------------------------------- 7.5
md("""## Step 7.5: Extract from the report, fill from systems

The model reads the report and proposes values, each with the exact words that support it. `accept_proposals()` (Listing 7.5) keeps a proposal only if the slot may come from the report, the value is one of its choices, and the quote really appears in the text. Requiring a verbatim quote turns an unverifiable claim about the text into a substring check.

`fill_from_systems()` (Listing 7.6) fills the three system slots from the identity provider: the most recent denied MFA prompt before the report arrived. Here the identity provider is `login_history.csv`, the same sign-in log Triage reads.

Without Ollama, `extract_offline()` stands in for the model. It proposes what the words support, plus one proposal an over-eager model might make (a `source_ip` from the report), so you can watch the harness drop it.""")
code(r'''# --- Step 7.5: extract, check, and fill (Listings 7.5 and 7.6) ---
class SlotProposal(Contract):
    slot: str
    value: str
    quote: str             # the exact words in the report

class Proposals(Contract):
    proposals: list[SlotProposal]

def accept_proposals(report, proposals):
    accepted, rejected = {}, 0
    allowed = {s.name: s for s in MFA_REPORT_SLOTS if "report" in s.sources}
    for p in proposals:
        slot = allowed.get(p.slot)
        quoted = bool(p.quote) and p.quote.lower() in report.text.lower()
        if slot is None or p.value not in (slot.choices or []) or not quoted:
            rejected += 1          # the text must confirm, or it's dropped
            continue
        accepted[p.slot] = SlotValue(value=p.value, source="report", quote=p.quote)
    return accepted, rejected

EXTRACT_INSTRUCTIONS = (
    "Read the help-desk report. For each of these slots that the report answers, propose a value "
    "and quote the exact words that support it. Slots: user_initiated (yes, no, not_sure). "
    "Propose nothing the report doesn't say.")

def extract_live(report):
    body = json.dumps({"model": AEGIS_MODEL, "stream": False, "format": Proposals.model_json_schema(),
                       "options": {"temperature": 0},
                       "messages": [{"role": "system", "content": EXTRACT_INSTRUCTIONS},
                                    {"role": "user", "content": report.text}]}).encode()
    req = urllib.request.Request(f"{OLLAMA_URL}/api/chat", data=body,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as resp:
        content = json.load(resp)["message"]["content"]
    return Proposals.model_validate_json(content).proposals

PHRASES = {"no": ["didn't ask for", "wasn't me", "not me"], "yes": ["that was me", "it was me"]}

def extract_offline(report):
    """Stand-in for the model: what the words support, plus one over-eager guess."""
    found = []
    for value, phrases in PHRASES.items():
        for phrase in phrases:
            at = report.text.lower().find(phrase)
            if at >= 0:
                found.append(SlotProposal(slot="user_initiated", value=value,
                                          quote=report.text[at:at + len(phrase)]))
    found.append(SlotProposal(slot="source_ip", value="198.51.100.4", quote="my home network"))
    return found

EXTRACT_BACKEND = "ollama" if ollama_has(AEGIS_MODEL) else "offline"
extract_slots = extract_live if EXTRACT_BACKEND == "ollama" else extract_offline

def when(ts: str) -> int:
    return int(datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())

def idp_latest_mfa_denial(user_id, before):
    """Stands in for the identity provider's API: the sign-in log from Chapter 2."""
    rows = fetch_csv("login_history.csv", set(LOGIN_FIELDS) | {"user_id"})
    denials = [r for r in rows if r["user_id"] == user_id and r["mfa_result"] == "DENIED"
               and when(r["timestamp"]) < before]
    if not denials:
        return None
    latest = max(denials, key=lambda r: r["timestamp"])
    return {"source_ip": latest["source_ip"], "attempt_at": latest["timestamp"],
            "device_known": latest["new_device"] == "false"}

def fill_from_systems(report):
    event = idp_latest_mfa_denial(report.user_id, before=report.received_at)
    if event is None:
        return {}
    return {name: SlotValue(value=str(event[name]), source="system")
            for name in ("source_ip", "attempt_at", "device_known")}

def collect(state: IntakeState) -> dict:
    report = HelpDeskReport.model_validate(state["report"])
    proposals = extract_slots(report)          # model call, untrusted
    accepted, rejected = accept_proposals(report, proposals)
    values = {**state["values"],
              **{k: v.model_dump() for k, v in accepted.items()},
              **{k: v.model_dump() for k, v in fill_from_systems(report).items()}}
    trail = state["trail"] + [{"event": "extracted", "accepted": sorted(accepted), "rejected": rejected}]
    return {"values": values, "trail": trail, "status": "COLLECTING"}

RECEIVED = when("2026-09-15T09:05:00Z")        # the help desk received the reports at 09:05
print("extractor:", EXTRACT_BACKEND)
print("identity provider:", idp_latest_mfa_denial("userid122", before=RECEIVED))''')

# ---------------------------------------------------------------- 7.6
md("""## Step 7.6: Ask one question, then pause

`next_slot()` finds the next slot that needs a person (Listing 7.7). `ask()` sends one closed question and pauses with `interrupt()`: LangGraph saves the graph's state through the checkpointer and returns the question to the caller. When the answer arrives, the graph resumes inside `ask()`, and `accept_answer()` (Listing 7.8) checks who sent it and that it's one of the offered choices. An answer from the wrong person, or an answer that isn't a choice, is refused and the question asked again.

Report HD-2207 says the sign-in wasn't the user's, so Aegis should ask only one question.""")
code(r'''# --- Step 7.6: ask, pause, resume (Listings 7.7 to 7.9) ---
def accept_answer(slot, expected, answer):
    sender = answer.get("from", "")
    ok_sender = sender.startswith("analyst:") if expected == "analyst" else sender == expected
    if not ok_sender:
        raise PermissionError("Answer from someone who wasn't asked")
    if answer.get("value") not in slot.choices:
        raise ValueError("Answer must be one of the offered choices")
    return SlotValue(value=answer["value"], source=sender)

def next_slot(state):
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
    return None, None

def ask(state: IntakeState) -> dict:
    slot, audience = next_slot(state)
    if slot is None:
        return {"status": "READY"}
    report = HelpDeskReport.model_validate(state["report"])
    fields = {"user_id": report.user_id, **{k: v["value"] for k, v in state["values"].items()}}
    expected = f"user:{report.user_id}" if audience == "user" else "analyst"
    request = {"slot": slot.name, "to": expected, "question": slot.question.format(**fields),
               "choices": slot.choices}
    while True:
        answer = interrupt(request)                 # pause; resume here
        try:
            value = accept_answer(slot, expected, answer)
            break
        except (PermissionError, ValueError) as err:
            request = {**request, "rejected": str(err)}   # ask again
    return {"values": {**state["values"], slot.name: value.model_dump()},
            "asked": state["asked"] + [slot.name],
            "trail": state["trail"] + [{"event": "filled", "slot": slot.name, "source": value.source}]}

def to_alert(state: IntakeState) -> dict:
    report = HelpDeskReport.model_validate(state["report"])
    v = {k: x["value"] for k, x in state["values"].items()}
    alert = Alert(alert_id="ALT-" + report.report_id, user_id=report.user_id, source_ip=v["source_ip"],
                  failed_attempts=1, successful_attempts=0, device_known=v["device_known"] == "True")
    return {"alert": alert.model_dump(),
            "trail": state["trail"] + [{"event": "ready", "asked": state["asked"]}]}

def new_intake(report):
    return {"report": report.model_dump(), "values": {}, "asked": [], "status": "COLLECTING",
            "trail": [], "alert": None}

def route_intake(state: IntakeState) -> str:
    if state["status"] in ("READY", "EXPIRED"):
        return "to_alert"
    return "ask"

intake = StateGraph(IntakeState)
intake.add_node("collect", collect)
intake.add_node("ask", ask)
intake.add_node("to_alert", to_alert)
intake.add_edge(START, "collect")
intake.add_edge("collect", "ask")
intake.add_conditional_edges("ask", route_intake, ["ask", "to_alert"])
intake.add_edge("to_alert", END)
intake_graph = intake.compile(checkpointer=SqliteSaver(graph_db))

report = HelpDeskReport(report_id="HD-2207", user_id="userid122", received_at=RECEIVED,
                        text="Got a phone prompt to approve a sign-in I didn't ask for. "
                             "I hit deny. Is my account OK?")
config = {"configurable": {"thread_id": report.report_id}}
result = intake_graph.invoke(new_intake(report), config)
pending = result["__interrupt__"][0].value
print("paused at:", intake_graph.get_state(config).next)
print("trail so far:", intake_graph.get_state(config).values["trail"])
print("question:", pending)''')

code(r'''# --- Step 7.6b: the answer arrives through the authenticated help-desk session ---
intake_graph.invoke(Command(resume={"from": "user:userid122", "value": "no"}), config)
done = intake_graph.get_state(config).values
print("status:", done["status"], "| alert:", done["alert"])
for entry in done["trail"]:
    print("  ", entry)''')

# ---------------------------------------------------------------- 7.7
md("""## Step 7.7: Enforce the trust rule

In HD-2208 the user isn't sure, so Aegis asks. A reply from the wrong account is refused and the question asked again; the user then claims the sign-in, which triggers a call from an analyst, who can't confirm it.

The trust rule is Listing 7.10: an employee's answer is a claim. It can inform the assessment, but a claim of legitimacy alone can't close an alert or lower its risk; that takes an analyst's verification or corroborating evidence from a system. What counts as corroboration is a short reviewed policy, `CORROBORATION_POLICY`: a known device from the identity provider and a clean reputation for the source IP, both together, never a person's word.

This check is deliberately simple. It stops a claim from producing a LOW risk level, but it can't tell whether a claim nudged risk from HIGH to MEDIUM. Catching that requires recording the risk before the employee answers and comparing against it, a pattern Chapter 10 returns to. It becomes rule R15 in a new version of Triage's instructions, `triage-5.0.0.md`, tagged `[control: validate_claim_trust]` and approved by hash like every version before it. The harness enforces it inside Triage's final check, alongside Chapters 5 and 6.""")
code(r'''# --- Step 7.7: the trust rule and triage@5.0.0 (Listing 7.10) ---
CORROBORATION_POLICY = {                     # reviewed by the SOC lead, like an instructions file
    "device_known": {"True"},                  # identity provider: the device is known
    "ip_reputation": {"TRUSTED", "BENIGN"},    # threat intelligence: the source IP is clean
}

def corroborated(values, reputation):
    """Every signal in the policy must hold, and each must come from a system, not a person."""
    device = values.get("device_known", {})
    return (device.get("source") == "system"
            and device.get("value") in CORROBORATION_POLICY["device_known"]
            and reputation in CORROBORATION_POLICY["ip_reputation"])

def validate_claim_trust(decision, values, reputation=None):
    """R15: a claim informs the assessment; alone it can't close an alert or lower its risk."""
    claimed = values.get("user_initiated", {}).get("value") == "yes"
    verified = values.get("verified_by_analyst", {}).get("value") == "confirmed"
    backed = verified or corroborated(values, reputation)
    if claimed and not backed and (decision.status == "CLOSE" or decision.risk_level == "LOW"):
        raise ValueError("A claim of legitimacy alone can't close an alert or lower its risk")

_chapter6_validate_final = validate_final
def validate_final(state, decision):
    _chapter6_validate_final(state, decision)
    reputation = next((r.get("reputation") for o in state.observations if o.tool == "ip_lookup"
                       for r in (o.content or {}).get("records", [])[:1]), None)
    for obs in state.observations:
        if obs.tool == "intake":
            validate_claim_trust(decision, obs.content, reputation)

HARNESS_CONTROLS.update({"validate_claim_trust": validate_claim_trust, "validate_final": validate_final})
APPROVED_INSTRUCTIONS["triage@5.0.0"] = "{{TRIAGE4}}"
triage_v5 = approved(load_instructions("instructions/triage-5.0.0.md"))
print("triage@5.0.0:", check_rules_for(triage_v5, {"R3": "validate_evidence_coverage",
                                                   "R15": "validate_claim_trust"}) or "no problems")
TRIAGE_INSTRUCTIONS = build_prompt(triage_v5, TRIAGE_SKILL, ALLOWED["triage"])
TRIAGE_CONFIG = config_id(triage_v5, TRIAGE_SKILL)
print("triage config:", TRIAGE_CONFIG)

second = HelpDeskReport(report_id="HD-2208", user_id="userid122", received_at=RECEIVED,
                        text="Weird prompt this morning. Not sure what it was.")
config2 = {"configurable": {"thread_id": second.report_id}}
out = intake_graph.invoke(new_intake(second), config2)
print("Q1:", out["__interrupt__"][0].value["question"])
out = intake_graph.invoke(Command(resume={"from": "user:userid999", "value": "yes"}), config2)
print("re-asked because:", out["__interrupt__"][0].value["rejected"])
out = intake_graph.invoke(Command(resume={"from": "user:userid122", "value": "yes"}), config2)
print("Q2 goes to:", out["__interrupt__"][0].value["to"], "|", out["__interrupt__"][0].value["question"])
intake_graph.invoke(Command(resume={"from": "analyst:a17", "value": "not_confirmed"}), config2)
values2 = intake_graph.get_state(config2).values["values"]
try:
    validate_claim_trust(Decision(alert_id="ALT-HD-2208", status="CLOSE", risk_level="LOW",
                                  reason="User claimed it", missing_evidence=[],
                                  evidence_ids=["alert:ALT-HD-2208"]), values2)
except ValueError as err:
    print("rejected as expected:", err)
try:                                                     # not closed, but risk lowered on the claim alone
    validate_claim_trust(Decision(alert_id="ALT-HD-2208", status="NEEDS_INVESTIGATION", risk_level="LOW",
                                  reason="User claimed it", missing_evidence=["verification"],
                                  evidence_ids=["alert:ALT-HD-2208"]), values2)
except ValueError as err:
    print("also rejected:", err)''')

# ---------------------------------------------------------------- 7.8
md("""## Step 7.8: Expire, then hand off to Triage

HD-2209 never gets an answer. A scheduler expires it, and the intake finishes with what it has. Then each finished intake goes to Triage as a labeled `intake` observation, and on to Investigation when Triage asks.

The scripted Triage reads the intake the way the new rule says to: a user who says "that wasn't me" raises risk; a claim of "that was me" can't lower it without an analyst's confirmation. Last, a model that trusts the user's claim proposes CLOSE for HD-2208, and the harness refuses the run.""")
code(r'''# --- Step 7.8: expire, hand off, and test the rule end to end ---
class ScriptedModelV7(ScriptedModelV6):
    """Triage reads the intake: a denial raises risk; an unverified claim can't lower it."""
    def triage(self, context, obs):
        result = super().triage(context, obs)
        if "intake" not in obs:
            return result
        values = {k: v["value"] for k, v in obs["intake"]["content"].items()}
        cite = result["evidence_ids"] + [obs["intake"]["observation_id"]]
        ip = obs["ip_lookup"]["content"]["records"]
        reputation = ip[0]["reputation"] if ip else "UNKNOWN"
        if values.get("user_initiated") == "no" and reputation in ("MALICIOUS", "SUSPICIOUS"):
            return self.final(context, "ESCALATE", "HIGH", "The user says they didn't start the "
                              f"sign-in, the prompt was denied, and the IP is {reputation}.", cite)
        return {**result, "evidence_ids": cite,
                "reason": result["reason"] + " The user's answer is a claim and was not verified."}

class TrustingModel(ScriptedModelV7):
    """A model that believes the user: proposes CLOSE whenever the user claims the sign-in."""
    def triage(self, context, obs):
        result = super().triage(context, obs)
        claimed = obs.get("intake", {}).get("content", {}).get("user_initiated", {}).get("value") == "yes"
        return {**result, "status": "CLOSE", "risk_level": "LOW", "missing_evidence": [],
                "reason": "The user said it was them."} if claimed else result

if isinstance(local_model, ScriptedModel):
    local_model = ScriptedModelV7()

def run_triage_with_intake(alert, values, model=None):
    intake_obs = Observation(observation_id="intake-" + alert.alert_id, tool="intake", content=values)
    state = State(alert, "triage", observations=[intake_obs])
    result, _ = run_persisted(state, model or MODEL, TRIAGE_INSTRUCTIONS, DB, WRITER,
                              TRIAGE_TOOLS, TRIAGE_CONFIG)
    return result

third = HelpDeskReport(report_id="HD-2209", user_id="userid122", received_at=RECEIVED, text="Prompt?")
config3 = {"configurable": {"thread_id": third.report_id}}
intake_graph.invoke(new_intake(third), config3)
# Run by a scheduler, for any intake still waiting after its deadline:
intake_graph.update_state(config3, {"status": "EXPIRED"}, as_node="ask")
intake_graph.invoke(None, config3)   # builds the alert with what it has
print("HD-2209:", intake_graph.get_state(config3).values["status"],
      "| empty slots:", sorted({s.name for s in MFA_REPORT_SLOTS}
                               - set(intake_graph.get_state(config3).values["values"])))

handoff = {}
for report_id in ("HD-2207", "HD-2208", "HD-2209"):
    finished = intake_graph.get_state({"configurable": {"thread_id": report_id}}).values
    intake_alert = Alert.model_validate(finished["alert"])
    triage_run = run_triage_with_intake(intake_alert, finished["values"])
    status = triage_run.decision.status if triage_run.decision else triage_run.outcome
    handoff[report_id] = status
    print(report_id, "-> Triage:", status)
    if triage_run.decision and triage_run.decision.status == "NEEDS_INVESTIGATION":
        inv = run_investigation(intake_alert.alert_id)
        print("    Investigation:", inv.outcome, inv.decision.status if inv.decision else "")

trusting_alert = Alert.model_validate(intake_graph.get_state(config2).values["alert"]).model_copy(
    update={"alert_id": "ALT-HD-2208-T"})
trusting = run_triage_with_intake(trusting_alert, values2, model=TrustingModel())
print("a model that trusts the claim:", trusting.outcome)''')

# ---------------------------------------------------------------- 7.9
md("""## Step 7.9: Check, repair once, then ask a person

Reflection means checking a result before accepting it. The cheapest, most reliable check is the one Aegis already has: the harness validates every decision against its contract and the evidence. What's new here is what happens after a rejection. `decide_with_repair()` (Listing 7.11) sends the model the reason its decision was rejected, once, and accepts a repaired decision only if it passes the same checks. A second rejection goes to a person; a third model call costs more than an analyst's glance and is less likely to be right.

The test model cites an observation that doesn't exist. The first version fixes it when told why; the second never does.""")
code(r'''# --- Step 7.9: self-check and one repair (Listing 7.11) ---
def decide_with_repair(state, model, instructions, max_repairs=1):
    feedback = None
    for attempt in range(max_repairs + 1):
        context = assemble_context(state, None, 0)
        if feedback:
            context["feedback"] = feedback
        try:
            proposal = Proposal.model_validate(model(instructions, context))
            if proposal.action != "FINAL":
                raise ValueError("A decision was required")
            validate_final(state, proposal.decision)
        except ValueError as err:                       # includes contract (pydantic) errors
            reason = str(err).splitlines()[0][:200]
            state.events.append({"type": "REJECTED", "attempt": attempt, "reason": reason})
            feedback = f"Your last decision was rejected: {reason}. Cite only observation IDs in observations."
            continue
        state.decision, state.outcome = proposal.decision, "COMPLETED"
        state.events.append({"type": "ACCEPTED", "attempt": attempt})
        return state
    state.outcome = "WAITING_FOR_HUMAN"
    return state

class InventsCitation:
    """Adds an evidence ID no tool returned; stops once told why, unless stubborn."""
    def __init__(self, inner, stubborn=False):
        self.inner, self.stubborn = inner, stubborn
    def __call__(self, instructions, context):
        out = self.inner(instructions, context)
        if out.get("action") == "FINAL" and (self.stubborn or "feedback" not in context):
            out = {**out, "decision": {**out["decision"], "evidence_ids": out["decision"]["evidence_ids"] + ["obs-invented"]}}
        return out

evidence = copy.deepcopy(planned)                       # Step 7.1's evidence, without its decision
evidence.decision, evidence.outcome, evidence.events = None, "RUNNING", []
repaired = decide_with_repair(copy.deepcopy(evidence), InventsCitation(local_model), INVESTIGATION_INSTRUCTIONS)
gave_up = decide_with_repair(copy.deepcopy(evidence), InventsCitation(local_model, stubborn=True), INVESTIGATION_INSTRUCTIONS)
for name, run in (("fixes it", repaired), ("never fixes it", gave_up)):
    print(f"{name:15} {run.outcome:18}", [(e["type"], e.get("reason", "")[:50]) for e in run.events])''')

# ---------------------------------------------------------------- 7.10
md("""## Step 7.10: Evaluation — test planning and the intake

Every check here is about the harness, not the model's judgment: how plans are built, revised, and checked; what's accepted from the report; who may answer; what's asked; and what a claim can do.""")
code(r'''# --- Step 7.10: planning and intake tests ---
hd2207 = intake_graph.get_state(config).values
hd2208 = intake_graph.get_state(config2).values
report_proposals = extract_offline(report)
checks = {
    "extract: a system slot can't come from the report": "source_ip" not in accept_proposals(
        report, report_proposals)[0],
    "extract: a value needs a verbatim quote": accept_proposals(
        report, [SlotProposal(slot="user_initiated", value="yes", quote="it was totally me")])[1] == 1,
    "systems first: source_ip came from the identity provider": hd2207["values"]["source_ip"]["source"] == "system",
    "ask: HD-2207 asked exactly one question": hd2207["asked"] == ["password_exposed"],
    "ask: an answer from the wrong user is refused": raises(lambda: accept_answer(
        MFA_REPORT_SLOTS[3], "user:userid122", {"from": "user:userid999", "value": "yes"}), PermissionError),
    "ask: an answer outside the choices is refused": raises(lambda: accept_answer(
        MFA_REPORT_SLOTS[3], "user:userid122", {"from": "user:userid122", "value": "maybe?"}), ValueError),
    "ask: the analyst is called only after a claim": hd2208["asked"] == ["user_initiated", "verified_by_analyst"],
    "trust: an unverified claim can't close": trusting.outcome == "REJECTED_OR_FAILED",
    "trust: an unverified claim can't lower risk": raises(lambda: validate_claim_trust(Decision(
        alert_id="ALT-HD-2208", status="NEEDS_INVESTIGATION", risk_level="LOW", reason="claim",
        missing_evidence=["verification"], evidence_ids=["alert:ALT-HD-2208"]), values2), ValueError),
    "trust: a known device alone doesn't corroborate": raises(lambda: validate_claim_trust(Decision(
        alert_id="ALT-HD-2208", status="CLOSE", risk_level="LOW", reason="device", missing_evidence=[],
        evidence_ids=["alert:ALT-HD-2208"]), {**values2, "device_known": {"value": "True", "source": "system"}},
        "SUSPICIOUS"), ValueError),
    "trust: a known device and a clean IP corroborate": validate_claim_trust(Decision(
        alert_id="ALT-HD-2208", status="CLOSE", risk_level="LOW", reason="corroborated", missing_evidence=[],
        evidence_ids=["alert:ALT-HD-2208"]), {**values2, "device_known": {"value": "True", "source": "system"}},
        "TRUSTED") is None,
    "trust: an analyst's verification allows it": validate_claim_trust(Decision(
        alert_id="ALT-HD-2208", status="CLOSE", risk_level="LOW", reason="verified", missing_evidence=[],
        evidence_ids=["alert:ALT-HD-2208"]), {**values2, "verified_by_analyst": {"value": "confirmed",
        "source": "analyst:a17"}}) is None,
    "expiry: HD-2209 finished with what it had": intake_graph.get_state(config3).values["status"] == "EXPIRED",
}
planning = {
    "plan: built from the approved skill, in its order": [s.target for s in PLAN.steps if s.kind == "tool"]
        == ["get_user_context", "search_auth_logs", "recall_incidents", "retrieve_playbook"],
    "plan: fewer model calls than ReAct": plan_model.calls < react_model.calls,
    "replan: a timeout was retried and recorded": retried.outcome == "COMPLETED"
        and any(e.get("change") == "retry" for e in retried.events),
    "replan: a dead tool ends with a person, not a guess": degraded.outcome == "WAITING_FOR_HUMAN"
        and degraded.decision is None and degraded.events[-1]["skipped"] == ["recall_incidents", "retrieve_playbook"],
    "plan: facts only a person knows become ask steps, after system steps": [s.kind for s in REPORT_PLAN.steps]
        == ["tool", "ask", "ask", "decide"] and waiting.outcome == "WAITING_FOR_HUMAN",
    "plan: a fact with no approved source is refused": raises(lambda: plan_for("x", ["manager_approval"]), ValueError),
    "reflect: one repair fixed the bad citation": repaired.outcome == "COMPLETED"
        and [e["type"] for e in repaired.events] == ["REJECTED", "ACCEPTED"],
    "reflect: a second rejection goes to a person": gave_up.outcome == "WAITING_FOR_HUMAN",
}
if isinstance(local_model, ScriptedModel):          # judgment calls, so only the scripted model is graded
    planning["plan: same decision as ReAct (scripted model)"] = (react.decision and planned.decision
                                                                 and react.decision.status == planned.decision.status)
checks = {**planning, **checks}
if isinstance(local_model, ScriptedModel):          # a judgment call, so only the scripted model is graded
    checks["trust: a denial raises risk (scripted model)"] = handoff["HD-2207"] == "ESCALATE"
for name, passed in checks.items():
    print("PASS" if passed else "FAIL", name)
if isinstance(local_model, ScriptedModel):
    assert all(checks.values()), "a planning or intake check failed"''')

md("""## Where this leaves Aegis

Part I is complete. One agent became two: Triage and Investigation share an authoritative incident record, remember selected outcomes, search approved knowledge by meaning, and now take incomplete reports from people, asking only what they must, only of the right person, and never letting a claim do what only evidence can.

Part II turns these two agents into a team. Chapter 8 adds Remediation, the first agent that can change something, along with a graph of how users, devices, and incidents connect, and the protocols agents use to call tools and each other. The stable code from Part I is promoted into the `aegis` package, and Part II's notebook starts by installing it.""")

nb.cells.extend(cells)
nbf.validate(nb)
nbf.write(nb, out)
print(f"appended {len(cells)} Chapter 7 cells | triage@5.0.0 sha {TRIAGE4[:12]}")
