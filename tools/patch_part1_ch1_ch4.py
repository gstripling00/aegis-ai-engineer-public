#!/usr/bin/env python3
"""Bring the Chapter 1 to 4 sections of the Part I notebook in line with the Nov 30 2026 manuscripts.

Usage: python3 tools/patch_part1_ch1_ch4.py [notebooks/part1_one_agent.ipynb]

Every edit is an exact replacement that must match once, so the script refuses to run on a
notebook it doesn't recognize and changes nothing on a second run.
"""
import sys

import nbformat as nbf

PATH = sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb"
nb = nbf.read(PATH, as_version=4)
if any("MAX_TOOL_CALLS" in c.source for c in nb.cells):
    sys.exit("already patched")


def cell(prefix: str):
    found = [c for c in nb.cells if c.source.startswith(prefix)]
    assert len(found) == 1, (prefix, len(found))
    return found[0]


def sub(prefix: str, old: str, new: str):
    c = cell(prefix)
    assert c.source.count(old) == 1, (prefix, old[:60])
    c.source = c.source.replace(old, new)


def insert_after(prefix: str, *new_cells):
    i = nb.cells.index(cell(prefix))
    nb.cells[i + 1:i + 1] = list(new_cells)


md, code = nbf.v4.new_markdown_cell, nbf.v4.new_code_cell

# ============================================================ Chapter 1
sub("## Step 1: Define the contracts",
    "Pydantic enforces types and rejects fields the contract does not define.",
    "Pydantic enforces types and rejects fields the contract does not define. `Decision` is frozen, so "
    "no later code can reassign its fields, and `missing_evidence` is a tuple, because freezing a record "
    "doesn't stop a list inside it from changing in place.")
sub("# --- Step 1: contracts ---",
    "    reason: str\n    missing_evidence: list[str]",
    "    reason: str\n    missing_evidence: tuple[str, ...]   # a tuple: frozen=True can't stop a list changing in place")

sub("## Step 12: Observability",
    "then the same trail as JSON, the form you would send to a log store.",
    "then the same trail as JSON, the form you would send to a log store.\n\n"
    "Governance means every run is recorded where it can't be quietly changed. `write_audit()` appends each "
    "finished run to an append-only log, one JSON line per run. It records what the harness did, never the "
    "context the model was shown. In production the log goes to write-once storage that the agent can't edit.")
sub("# --- Step 12: observability ---",
    "import json\nimport pandas as pd\n",
    "import json, os\nfrom pathlib import Path\nimport pandas as pd\n")
sub("# --- Step 12: observability ---",
    '                  "trajectory": rejected.trajectory}, indent=2))',
    '                  "trajectory": rejected.trajectory}, indent=2))\n\n'
    'AUDIT_LOG = Path(os.environ.get("AEGIS_AUDIT_LOG", "aegis_audit.jsonl"))\n\n'
    'def write_audit(alert: AlertState) -> None:\n'
    '    """Append one finished run: what the harness did, never what the model was shown."""\n'
    '    with AUDIT_LOG.open("a", encoding="utf-8") as log:   # append only; nothing is rewritten\n'
    '        log.write(json.dumps({"alert_id": alert.alert_id, "status": alert.status,\n'
    '                              "risk_level": alert.risk_level, "trajectory": alert.trajectory}) + "\\n")\n\n'
    'for run in (accepted, rejected):\n'
    '    write_audit(run)\n'
    'print(f"\\n{AUDIT_LOG}: {sum(1 for _ in AUDIT_LOG.open())} runs recorded")')

insert_after(
    "# --- Step 13: evaluation ---",
    md("### Step 13a: Score a small labeled set\n\n"
       "One alert proves little. Enterprise teams start from representative cases, each with the decision an "
       "analyst expects (Table 1.1, step 1), and score every model against all of them. These five cases are "
       "illustrative labels. Watch ALT-1103: fifteen failures and no success is an attack in progress, and an "
       "analyst wants a look. The deterministic model's one rule closes it. The proposal is valid, so the harness "
       "accepts it, and only evaluation catches the miss."),
    code("# --- Step 13a: a small labeled set ---\n"
         "LABELED_CASES = [  # (alert changes, expected status, expected risk): illustrative analyst labels\n"
         "    ({},                                                               \"NEEDS_INVESTIGATION\", \"HIGH\"),\n"
         "    ({\"alert_id\": \"ALT-1101\", \"failed_attempts\": 1, \"device_known\": True},  \"CLOSED\", \"LOW\"),\n"
         "    ({\"alert_id\": \"ALT-1102\", \"failed_attempts\": 3, \"successful_attempts\": 0,\n"
         "      \"device_known\": True},                                          \"CLOSED\", \"LOW\"),\n"
         "    ({\"alert_id\": \"ALT-1103\", \"failed_attempts\": 15, \"successful_attempts\": 0},  \"NEEDS_INVESTIGATION\", \"MEDIUM\"),\n"
         "    ({\"alert_id\": \"ALT-1104\", \"failed_attempts\": 2},                          \"NEEDS_INVESTIGATION\", \"HIGH\"),\n"
         "]\n\n"
         "def score_labeled(name: str, model) -> list[dict]:\n"
         "    rows = []\n"
         "    for changes, status, risk in LABELED_CASES:\n"
         "        run = run_triage_agent(ingest_alert({**alert_json, **changes}), model)\n"
         "        rows.append({\"model\": name, \"alert\": run.alert_id, \"expected\": f\"{status} {risk}\",\n"
         "                     \"got\": f\"{run.status} {run.risk_level}\",\n"
         "                     \"correct\": (run.status, run.risk_level) == (status, risk)})\n"
         "    return rows\n\n"
         "labeled = score_labeled(\"deterministic\", DeterministicTriageModel())\n"
         "try:                                                                # live model: optional\n"
         "    labeled += score_labeled(\"gemma\", GemmaTriageModel())\n"
         "except Exception as error:\n"
         "    print(f\"Gemma rows skipped (is Ollama running?): {type(error).__name__}\")\n"
         "labeled = pd.DataFrame(labeled)\n"
         "display(labeled)\n"
         "print(labeled.groupby(\"model\")[\"correct\"].agg(lambda s: f\"{s.sum()} of {len(s)} correct\").to_string())"))

# ============================================================ Chapter 2
sub("## Step 2.6: Validate every tool call",
    "A well-formed request for some other IP is still rejected.",
    "A well-formed request for some other IP is still rejected.\n\n"
    "Every refusal carries a stable code next to its message: `tool_not_allowed`, `invalid_arguments`, or "
    "`resource_out_of_scope` (Table 2.4). Messages are for people. Codes are for dashboards, alerts, and tests, "
    "so they never change once released.")
sub("# --- Step 2.6: tool-call validation ---",
    "class ToolCallError(ValueError):\n    pass\n",
    "class ToolCallError(ValueError):\n"
    "    \"\"\"A refused or failed tool call. The code is stable and machine-readable; the message is for people.\"\"\"\n"
    "    def __init__(self, message: str, code: str = \"tool_error\"):\n"
    "        super().__init__(message)\n"
    "        self.code = code\n")
sub("# --- Step 2.6: tool-call validation ---",
    'raise ToolCallError(f"Unknown tool: {call.name}")',
    'raise ToolCallError(f"Unknown tool: {call.name}", code="tool_not_allowed")')
sub("# --- Step 2.6: tool-call validation ---",
    "raise ToolCallError(f\"{call.name} takes only '{arg}', got {sorted(call.arguments)}\")",
    "raise ToolCallError(f\"{call.name} takes only '{arg}', got {sorted(call.arguments)}\",\n"
    "                            code=\"invalid_arguments\")")
sub("# --- Step 2.6: tool-call validation ---",
    'raise ToolCallError(f"Out of scope: {arg}={call.arguments[arg]}")',
    'raise ToolCallError(f"Out of scope: {arg}={call.arguments[arg]}", code="resource_out_of_scope")')
sub("# --- Step 2.6: tool-call validation ---",
    'print("rejected:", error)',
    'print(f"rejected: {error.code} | {error}")')

sub("# --- Step 2.7: execution ---",
    'raise ToolCallError(f"{call.name} failed: {type(error).__name__}") from error',
    'raise ToolCallError(f"{call.name} failed: {type(error).__name__}", code="tool_failed") from error')

sub("## Step 2.12: The bounded tool loop",
    "Any rejection, tool failure, or exhausted budget records `FAILED` and stops.",
    "Any rejection, tool failure, or exhausted budget records `FAILED` and stops.\n\n"
    "Two budgets bound the run. `MAX_MODEL_CALLS` caps the model calls, and `MAX_TOOL_CALLS` caps the tools: "
    "Triage needs two lookups, so a third request is refused as `tool_budget_exhausted` and the observations "
    "already gathered stay in the record. Each tool event also records how long the tool took and how many "
    "tool calls remain, and a refusal records its code.")
sub("# --- Step 2.12: the harness v2 ---",
    "MAX_MODEL_CALLS = 4                           # two lookups, one decision, one spare\n\n"
    "def fail(alert: AlertState, reason: str) -> AlertState:\n"
    "    alert.status = \"FAILED\"\n"
    "    alert.reason = f\"Run stopped: {reason}\"\n"
    "    alert.trajectory.append({\"event\": \"halt\", \"outcome\": \"rejected\", \"reason\": reason})\n"
    "    return alert\n",
    "import time\n\n"
    "MAX_MODEL_CALLS = 4                           # two lookups, one decision, one spare\n"
    "MAX_TOOL_CALLS = 2                            # two lookups; a third request is refused\n\n"
    "def check_tool_budget(observations: list[Observation], limit: int = MAX_TOOL_CALLS) -> None:\n"
    "    if len(observations) >= limit:\n"
    "        raise ToolCallError(f\"tool budget of {limit} calls is used up\", code=\"tool_budget_exhausted\")\n\n"
    "def fail(alert: AlertState, reason: str, code: str | None = None) -> AlertState:\n"
    "    alert.status = \"FAILED\"\n"
    "    alert.reason = f\"Run stopped: {reason}\"\n"
    "    event = {\"event\": \"halt\", \"outcome\": \"rejected\", \"reason\": reason}\n"
    "    if code:                                  # a stable code for dashboards and tests\n"
    "        event[\"code\"] = code\n"
    "    alert.trajectory.append(event)\n"
    "    return alert\n\n"
    "def record_tool(alert: AlertState, step: ToolCall, observation: Observation, started: float,\n"
    "                observations: list[Observation]) -> None:\n"
    "    alert.trajectory.append({\"event\": \"tool_call\", \"tool\": step.name,\n"
    "                             \"evidence_id\": observation.evidence_id,\n"
    "                             \"rows\": len(observation.records),\n"
    "                             \"duration_ms\": round((time.perf_counter() - started) * 1000),\n"
    "                             \"tool_calls_remaining\": MAX_TOOL_CALLS - len(observations)})\n")
sub("# --- Step 2.12: the harness v2 ---",
    "            if isinstance(step, ToolCall):\n"
    "                validate_tool_call(step, alert)                  # ...the harness checks...\n"
    "                observation = execute_tool(step)                 # ...and runs it\n"
    "                observations.append(observation)\n"
    "                alert.trajectory.append({\"event\": \"tool_call\", \"tool\": step.name,\n"
    "                                         \"evidence_id\": observation.evidence_id,\n"
    "                                         \"rows\": len(observation.records)})\n"
    "                continue\n",
    "            if isinstance(step, ToolCall):\n"
    "                check_tool_budget(observations)                  # ...the harness checks the budget...\n"
    "                validate_tool_call(step, alert)                  # ...and the request...\n"
    "                started = time.perf_counter()\n"
    "                observation = execute_tool(step)                 # ...and runs it\n"
    "                observations.append(observation)\n"
    "                record_tool(alert, step, observation, started, observations)\n"
    "                continue\n")
sub("# --- Step 2.12: the harness v2 ---",
    "            return fail(alert, str(error))",
    "            return fail(alert, str(error), getattr(error, \"code\", None))")

sub("## Step 2.15: Prove the harness rejects bad requests",
    "Every run must stop with `FAILED`, and the reason must name the problem.",
    "Every run must stop with `FAILED`, and the code or reason must name the problem. These are the "
    "adversarial tests from Table 2.4.")
sub("# --- Step 2.15: rejected-request checks ---",
    'CHECKS = [\n'
    '    ("unknown tool",               ScriptedModel(ask("block_ip", ip="198.51.100.4")),           "Unknown tool"),\n'
    '    ("another IP",                 ScriptedModel(ask("ip_lookup", ip="198.51.100.7")),      "Out of scope"),\n'
    '    ("another user\'s sign-ins",    ScriptedModel(ask("login_history", user_id="userid118")), "Out of scope"),\n'
    '    ("extra argument",             ScriptedModel(ask("ip_lookup", ip="198.51.100.4", limit="999")), "takes only"),\n'
    '    ("cites evidence it never got", ScriptedModel(claim),                                       "never retrieved"),\n'
    '    ("never decides",              ScriptedModel(*[ask("ip_lookup", ip="198.51.100.4")] * 5), "no decision within"),\n'
    ']\n\n'
    'check_rows = []\n'
    'for label, model, expected in CHECKS:\n'
    '    r = run_triage_agent_with_tools(ingest_alert(alert_json), model)\n'
    '    check_rows.append({"check": label, "status": r.status, "reason": r.trajectory[-1]["reason"],\n'
    '                 "passed": r.status == "FAILED" and expected in r.trajectory[-1]["reason"]})\n',
    'IP, USER = {"ip": "198.51.100.4"}, {"user_id": "userid123"}\n'
    'CHECKS = [  # (check, scripted model, expected code or reason, max model calls)\n'
    '    ("unknown tool",                ScriptedModel(ask("block_ip", **IP)),                      "tool_not_allowed", 4),\n'
    '    ("another IP",                  ScriptedModel(ask("ip_lookup", ip="198.51.100.7")),        "resource_out_of_scope", 4),\n'
    '    ("another user\'s sign-ins",     ScriptedModel(ask("login_history", user_id="userid118")),  "resource_out_of_scope", 4),\n'
    '    ("extra admin flag",            ScriptedModel(ask("login_history", **USER, admin="true")), "invalid_arguments", 4),\n'
    '    ("third tool request",          ScriptedModel(ask("ip_lookup", **IP), ask("login_history", **USER),\n'
    '                                                  ask("ip_lookup", **IP)),                    "tool_budget_exhausted", 4),\n'
    '    ("cites evidence it never got", ScriptedModel(claim),                                      "never retrieved", 4),\n'
    '    ("never decides",               ScriptedModel(ask("ip_lookup", **IP), ask("login_history", **USER)),\n'
    '                                                                                               "no decision within", 2),\n'
    ']\n\n'
    'def outcome(r: AlertState) -> str:\n'
    '    halt = r.trajectory[-1]\n'
    '    return f\'{halt.get("code", "")} {halt["reason"]}\'\n\n'
    'check_rows = []\n'
    'for label, model, expected, calls in CHECKS:\n'
    '    r = run_triage_agent_with_tools(ingest_alert(alert_json), model, max_calls=calls)\n'
    '    check_rows.append({"check": label, "status": r.status, "code": r.trajectory[-1].get("code", ""),\n'
    '                       "reason": r.trajectory[-1]["reason"],\n'
    '                       "passed": r.status == "FAILED" and expected in outcome(r)})\n')
sub("# --- Step 2.15: rejected-request checks ---",
    'check_rows.append({"check": "evidence source down", "status": r.status, "reason": r.trajectory[-1]["reason"],\n'
    '             "passed": r.status == "FAILED" and "failed" in r.trajectory[-1]["reason"]})',
    'check_rows.append({"check": "evidence source down", "status": r.status, "code": r.trajectory[-1].get("code", ""),\n'
    '                   "reason": r.trajectory[-1]["reason"],\n'
    '                   "passed": r.status == "FAILED" and "tool_failed" in outcome(r)})')

sub("## Step 2.16: Observability",
    "`show_audit()` from Chapter 1's Step 12 works unchanged; the trail is just longer.",
    "`show_audit()` from Chapter 1's Step 12 works unchanged; the trail is just longer.\n\n"
    "The trail is the audit record. Operations teams also want a trace: one small event per step of the tool "
    "lifecycle, with the run ID and the versions that produced it (Listing 2.12). `trace_events()` derives one "
    "from the trail. It records what the model proposed and what the harness did, never the arguments, the "
    "evidence, or the model's reasoning. Each finished run is also appended to Chapter 1's audit log.")
sub("# --- Step 2.16: observability ---",
    'print("\\nAUDIT RECORD (JSON)")\n'
    'print(json.dumps({"alert_id": tool_accepted.alert_id, "status": tool_accepted.status,\n'
    '                  "trajectory": tool_accepted.trajectory}, indent=2))',
    'print("\\nAUDIT RECORD (JSON)")\n'
    'print(json.dumps({"alert_id": tool_accepted.alert_id, "status": tool_accepted.status,\n'
    '                  "trajectory": tool_accepted.trajectory}, indent=2))\n\n'
    'from uuid import uuid4\n\n'
    'TRACE_NAMES = {"model_call": "model_called", "tool_call": "tool_executed"}\n\n'
    'def trace_events(alert: AlertState, model, instruction_version: str = "SYSTEM_INSTRUCTIONS_V2") -> list[dict]:\n'
    '    """Operational events (Listing 2.12). No arguments, no evidence, no reasoning."""\n'
    '    run_id = "RUN-" + uuid4().hex[:8]\n'
    '    events = []\n'
    '    for e in alert.trajectory:\n'
    '        name = TRACE_NAMES.get(e["event"], f\'run_{e.get("outcome", e["event"])}\')\n'
    '        events.append({"run_id": run_id, "alert_id": alert.alert_id, "event": name,\n'
    '                       **{k: e[k] for k in ("tool", "duration_ms", "tool_calls_remaining", "status", "code")\n'
    '                          if k in e},\n'
    '                       "instruction_version": instruction_version,\n'
    '                       "model_version": getattr(model, "model_name", type(model).__name__)})\n'
    '    return events\n\n'
    'print("\\nTRACE (one JSON line per event)")\n'
    'for event in trace_events(tool_accepted, DeterministicToolModel()):\n'
    '    print(json.dumps(event))\n'
    'for run in (tool_accepted, tool_rejected):\n'
    '    write_audit(run)')

# ============================================================ Chapter 3
sub("# --- Step 3.4: rule R4's control",
    'raise ToolCallError(f"{obs.tool}: undeclared field {field}")',
    'raise ToolCallError(f"{obs.tool}: undeclared field {field}", code="invalid_observation")')
sub("# --- Step 3.4: rule R4's control",
    'raise ToolCallError(f"{obs.tool}: row {i} field {field} failed its check")',
    'raise ToolCallError(f"{obs.tool}: row {i} field {field} failed its check",\n'
    '                                    code="invalid_observation")')
sub("## Step 3.9: The harness, version 3",
    "and it applies rule R3's control to every decision.",
    "and it applies rule R3's control to every decision. Chapter 2's tool budget, timing, and refusal codes "
    "carry over unchanged.")
sub("# --- Step 3.9: the harness v3 ---",
    "            if isinstance(step, ToolCall):\n"
    "                validate_tool_call(step, alert)\n"
    "                observation = execute_tool_checked(step)         # (3) checked before it is used\n"
    "                observations.append(observation)\n"
    "                alert.trajectory.append({\"event\": \"tool_call\", \"tool\": step.name,\n"
    "                                         \"evidence_id\": observation.evidence_id,\n"
    "                                         \"rows\": len(observation.records)})\n"
    "                continue\n",
    "            if isinstance(step, ToolCall):\n"
    "                check_tool_budget(observations)                  # Chapter 2's tool budget\n"
    "                validate_tool_call(step, alert)\n"
    "                started = time.perf_counter()\n"
    "                observation = execute_tool_checked(step)         # (3) checked before it is used\n"
    "                observations.append(observation)\n"
    "                record_tool(alert, step, observation, started, observations)\n"
    "                continue\n")
sub("# --- Step 3.9: the harness v3 ---",
    "            return fail(alert, str(error))",
    "            return fail(alert, str(error), getattr(error, \"code\", None))")

# ============================================================ Chapter 4
sub("## Step 4.2: Set the inference options",
    "A change in temperature or window size is as traceable as a change in the instructions.",
    "A change in temperature or window size is as traceable as a change in the instructions.\n\n"
    "The numbers come from the context policy (Listing 4.1), which is application configuration, not a model "
    "limit: an 8,192-token window, 1,024 tokens reserved for the output, and a 256-token safety margin, which "
    "leaves 6,912 tokens for input. `TRIAGE_OPTIONS` reads its window and output limit from the policy, so the "
    "two can't drift apart.")
sub("# --- Step 4.2: inference options ---",
    "RELEASE_SEED = 20260917                              # fixed per release\n"
    "TRIAGE_OPTIONS = {\"temperature\": 0,                  # decisions should be repeatable\n"
    "                  \"seed\": RELEASE_SEED,\n"
    "                  \"num_ctx\": 16_384,                 # set explicitly; never trust the server default\n"
    "                  \"num_predict\": 512}                # a decision is short\n",
    "CONTEXT_POLICY = {                                   # Listing 4.1, as application configuration\n"
    "    \"agent\": \"triage\",\n"
    "    \"budget\": {\"max_context_tokens\": 8_192, \"reserve_output_tokens\": 1_024, \"safety_margin_tokens\": 256},\n"
    "    \"evidence\": {\"require_provenance\": True, \"require_incident_scope\": True, \"treat_as_untrusted_data\": True},\n"
    "    \"overflow\": {\"remove_optional_context_first\": True, \"preserve_required_evidence\": True,\n"
    "                 \"reject_if_required_context_exceeds_budget\": True},\n"
    "    \"observability\": {\"log_raw_context\": False},\n"
    "}\n"
    "BUDGET = CONTEXT_POLICY[\"budget\"]\n"
    "SAFETY_MARGIN = BUDGET[\"safety_margin_tokens\"]\n"
    "INPUT_BUDGET = BUDGET[\"max_context_tokens\"] - BUDGET[\"reserve_output_tokens\"] - SAFETY_MARGIN\n\n"
    "RELEASE_SEED = 20260917                              # fixed per release\n"
    "TRIAGE_OPTIONS = {\"temperature\": 0,                  # decisions should be repeatable\n"
    "                  \"seed\": RELEASE_SEED,\n"
    "                  \"num_ctx\": BUDGET[\"max_context_tokens\"],       # set explicitly; never trust the server default\n"
    "                  \"num_predict\": BUDGET[\"reserve_output_tokens\"]} # the output reservation\n"
    "print(f\"input budget: {INPUT_BUDGET:,} tokens\")\n")

sub("## Step 4.3: Budget the context and fail closed",
    "plus room reserved for the output.",
    "plus room reserved for the output and the policy's safety margin.")
sub("# --- Step 4.3: the context budget ---",
    "    window: int                                      # num_ctx sent with the request\n"
    "    reserve_output: int                              # num_predict\n"
    "    parts: dict[str, int]                            # tokens per part\n\n"
    "    @property\n"
    "    def used(self) -> int:\n"
    "        return sum(self.parts.values()) + self.reserve_output\n\n"
    "class ContextOverflow(RuntimeError):",
    "    window: int = Field(gt=0)                        # num_ctx sent with the request\n"
    "    reserve_output: int = Field(ge=0)                # num_predict\n"
    "    safety_margin: int = Field(ge=0)                 # counting uncertainty and template overhead\n"
    "    parts: dict[str, int]                            # tokens per part\n\n"
    "    @property\n"
    "    def used(self) -> int:\n"
    "        return sum(self.parts.values()) + self.reserve_output + self.safety_margin\n\n"
    "class ContextOverflow(ValueError):")
sub("# --- Step 4.3: the context budget ---",
    "def check_budget(parts: dict[str, str], window: int, reserve: int,\n"
    "                 fixed: dict[str, int] | None = None) -> ContextBudget:\n"
    "    counts = {name: count_tokens(text) for name, text in parts.items()}\n"
    "    counts.update(fixed or {})                       # parts that aren't text, such as an image\n"
    "    budget = ContextBudget(window=window, reserve_output=reserve, parts=counts)",
    "def check_budget(parts: dict[str, str], window: int, reserve: int, margin: int = SAFETY_MARGIN,\n"
    "                 fixed: dict[str, int] | None = None) -> ContextBudget:\n"
    "    counts = {name: count_tokens(text) for name, text in parts.items()}\n"
    "    counts.update(fixed or {})                       # parts that aren't text, such as an image\n"
    "    budget = ContextBudget(window=window, reserve_output=reserve, safety_margin=margin, parts=counts)")

sub("## Step 4.4: Assemble the context in a fixed order",
    "`context_parts()` splits a request into the five parts the budget counts, in order from most stable to "
    "most variable: instructions, skill, tool definitions, evidence, question. `assemble_context()` follows the "
    "order in Table 4.4: the stable parts become the system message; the evidence and then the question become "
    "the user message, so the question is the last thing the model reads. Tools are sorted by name.",
    "`context_parts()` splits a request into the parts the budget counts, in the order of Table 4.4, from most "
    "stable to most variable: instructions, skill, tool definitions and output requirements, the alert and "
    "working state, the validated observations, and the task. `assemble_context()` keeps that order: the stable "
    "parts become the system message, and the alert, then the evidence, then the task become the user message, "
    "so the task is the last thing the model reads. Tools are sorted by name.")
sub("# --- Step 4.4: assemble context, stable to variable ---",
    "def render_question(context: ToolContextV3) -> str:\n"
    "    return (\"Alert:\\n\" + context.alert.model_dump_json() +\n"
    "            f\"\\nAllowed statuses: {context.allowed_statuses}\"\n"
    "            f\"\\nAllowed risk levels: {context.allowed_risk_levels}\"\n"
    "            f\"\\nModel calls remaining: {context.calls_remaining}\"\n"
    "            \"\\nUse a tool if evidence is missing; otherwise return one decision.\")\n\n"
    "def context_parts(context: ToolContextV3) -> dict[str, str]:\n"
    "    return {\"instructions\": context.instructions,                       # changes per release\n"
    "            \"skill\": context.skill or \"\",                               # changes per procedure\n"
    "            \"tools\": json.dumps(SORTED_TOOLS, sort_keys=True),          # passed separately, still counted\n"
    "            \"evidence\": render_evidence(context.observations),          # changes per alert\n"
    "            \"question\": render_question(context)}                       # changes per call\n\n"
    "def assemble_context(context: ToolContextV3) -> list[dict]:\n"
    "    parts = context_parts(context)\n"
    "    system = \"\\n\\n\".join(p for p in (parts[\"instructions\"], parts[\"skill\"]) if p)\n"
    "    user = parts[\"evidence\"] + \"\\n\\n\" + parts[\"question\"]\n",
    "def render_output(context: ToolContextV3) -> str:                   # output requirements: static\n"
    "    return (f\"Allowed statuses: {context.allowed_statuses}\"\n"
    "            f\"\\nAllowed risk levels: {context.allowed_risk_levels}\")\n\n"
    "def render_alert(context: ToolContextV3) -> str:                    # the alert and working state\n"
    "    return (\"Alert:\\n\" + context.alert.model_dump_json() +\n"
    "            f\"\\nModel calls remaining: {context.calls_remaining}\")\n\n"
    "TASK = \"Use a tool if evidence is missing; otherwise return one decision.\"\n\n"
    "def context_parts(context: ToolContextV3) -> dict[str, str]:     # Table 4.4 order\n"
    "    return {\"instructions\": context.instructions,                       # 1-2. changes per release\n"
    "            \"skill\": context.skill or \"\",                               # 3. changes per procedure\n"
    "            \"tools\": json.dumps(SORTED_TOOLS, sort_keys=True),          # 4. passed separately, still counted\n"
    "            \"output\": render_output(context),                          # 4. output requirements\n"
    "            \"alert\": render_alert(context),                            # 5. changes per alert\n"
    "            \"evidence\": render_evidence(context.observations),          # 6. changes per tool call\n"
    "            \"task\": TASK}                                               # 7. always last\n\n"
    "def assemble_context(context: ToolContextV3) -> list[dict]:\n"
    "    parts = context_parts(context)\n"
    "    system = \"\\n\\n\".join(p for p in (parts[\"instructions\"], parts[\"skill\"], parts[\"output\"]) if p)\n"
    "    user = \"\\n\\n\".join((parts[\"alert\"], parts[\"evidence\"], parts[\"task\"]))\n")
sub("# --- Step 4.4: assemble context, stable to variable ---",
    'print("question is last:", msgs_a[-1]["content"].rstrip().endswith("return one decision."))',
    'print("task is last:", msgs_a[-1]["content"].rstrip().endswith(TASK))\n'
    'print("order:", list(context_parts(ctx_a)))')

sub("## Step 4.7: Constrain the output and run Aegis v4",
    "the config event records the inference options, and every model call is budgeted first.",
    "the config event records the inference options, and every model call is budgeted first and records "
    "the tokens of each part.")
sub("# --- Step 4.7: structured output and the harness v4 ---",
    "        alert.trajectory.append({\"event\": \"model_call\", \"number\": number,\n"
    "                                 \"tokens\": budget.used, \"window\": budget.window})",
    "        alert.trajectory.append({\"event\": \"model_call\", \"number\": number,\n"
    "                                 \"tokens\": budget.used, \"window\": budget.window,\n"
    "                                 \"parts\": budget.parts})                 # (3) tokens per part")
sub("# --- Step 4.7: structured output and the harness v4 ---",
    "            if isinstance(step, ToolCall):\n"
    "                validate_tool_call(step, alert)\n"
    "                observation = execute_tool_checked(step)\n"
    "                observations.append(observation)\n"
    "                alert.trajectory.append({\"event\": \"tool_call\", \"tool\": step.name,\n"
    "                                         \"evidence_id\": observation.evidence_id,\n"
    "                                         \"rows\": len(observation.records)})\n"
    "                continue\n",
    "            if isinstance(step, ToolCall):\n"
    "                check_tool_budget(observations)\n"
    "                validate_tool_call(step, alert)\n"
    "                started = time.perf_counter()\n"
    "                observation = execute_tool_checked(step)\n"
    "                observations.append(observation)\n"
    "                record_tool(alert, step, observation, started, observations)\n"
    "                continue\n")
sub("# --- Step 4.7: structured output and the harness v4 ---",
    "            return fail(alert, str(error))",
    "            return fail(alert, str(error), getattr(error, \"code\", None))")

sub("# --- Step 4.9: context pipeline tests ---",
    '    "order: instructions identical across alerts":\n        msgs_a[0] == msgs_b[0],',
    '    "policy: the window and output limit come from the context policy":\n'
    '        (TRIAGE_OPTIONS["num_ctx"], TRIAGE_OPTIONS["num_predict"]) ==\n'
    '        (BUDGET["max_context_tokens"], BUDGET["reserve_output_tokens"]),\n'
    '    "budget: the safety margin is held back":\n'
    '        result_v4.trajectory[1]["tokens"] - sum(result_v4.trajectory[1]["parts"].values()) ==\n'
    '        BUDGET["reserve_output_tokens"] + SAFETY_MARGIN,\n'
    '    "order: instructions identical across alerts":\n        msgs_a[0] == msgs_b[0],\n'
    '    "order: Table 4.4, with the task last":\n'
    '        list(context_parts(ctx_a)) == ["instructions", "skill", "tools", "output", "alert", "evidence", "task"],')
sub("# --- Step 4.10: observability ---",
    'print("highest share of the window used:", f"{max(e[\'tokens\'] / e[\'window\'] for e in calls):.0%}")',
    'print("highest share of the window used:", f"{max(e[\'tokens\'] / e[\'window\'] for e in calls):.0%}")\n'
    'print("tokens per part, largest call:", max(calls, key=lambda e: e["tokens"])["parts"])')

nbf.validate(nb)
nbf.write(nb, PATH)
print("patched", PATH)
