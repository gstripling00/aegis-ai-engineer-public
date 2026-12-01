#!/usr/bin/env python3
"""Chapter 4 lab: a context assembler that reduces before it rejects, and per-call timings.

Usage: python3 tools/patch_part1_ch4_assembler.py [notebooks/part1_one_agent.ipynb]
Run after patch_part1_ch1_ch4.py. Every edit must match exactly once.
"""
import sys

import nbformat as nbf

PATH = sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb"
nb = nbf.read(PATH, as_version=4)
assert any("MAX_TOOL_CALLS" in c.source for c in nb.cells), "run patch_part1_ch1_ch4.py first"
if any("class ContextAssembler" in c.source for c in nb.cells):
    sys.exit("already patched")


def cell(prefix):
    found = [c for c in nb.cells if c.source.startswith(prefix)]
    assert len(found) == 1, (prefix, len(found))
    return found[0]


def sub(prefix, old, new):
    c = cell(prefix)
    assert c.source.count(old) == 1, (prefix, old[:70])
    c.source = c.source.replace(old, new)


def insert_after(prefix, *new):
    i = nb.cells.index(cell(prefix))
    nb.cells[i + 1:i + 1] = list(new)


md, code = nbf.v4.new_markdown_cell, nbf.v4.new_code_cell
S44 = "# --- Step 4.4: assemble context, stable to variable ---"

# ------------------------------------------------------------- Step 4.4: evidence can carry a summary
sub(S44,
    'def render_evidence(observations: list[Observation]) -> str:\n'
    '    if not observations:\n'
    '        return "Evidence: none retrieved yet."\n'
    '    return "Evidence:\\n" + "\\n".join(o.model_dump_json(exclude={"arguments"}) for o in observations)',
    'def render_evidence(observations: list[Observation], summaries: dict | None = None) -> str:\n'
    '    if not observations:\n'
    '        return "Evidence: none retrieved yet."\n'
    '    lines = []\n'
    '    for o in observations:\n'
    '        lines.append(o.model_dump_json(exclude={"arguments"}))\n'
    '        if summaries and o.evidence_id in summaries:           # rows left out, summarized in code\n'
    '            lines.append(json.dumps({"evidence_id": o.evidence_id, "older_rows": summaries[o.evidence_id]}))\n'
    '    return "Evidence:\\n" + "\\n".join(lines)')
sub(S44,
    '"evidence": render_evidence(context.observations),',
    '"evidence": render_evidence(context.observations, getattr(context, "evidence_summaries", None)),')

# ------------------------------------------------------------- Step 4.4b: the assembler
insert_after(
    S44,
    md("## Step 4.4b: The context assembler\n\n"
       "Steps 4.2 to 4.4 built the pieces. `ContextAssembler` joins them into the one component Figure 4.10 "
       "describes. For each model call it takes the approved instructions, skill, tools, alert, and validated "
       "observations, puts them in Table 4.4's order, budgets them against the context policy, and returns the "
       "package together with what it needs to record: the tokens of each part, the evidence IDs it carries, "
       "and any reductions it made.\n\n"
       "When a package doesn't fit, the policy says to remove optional detail first, never required context. "
       "Only reductions listed in `APPROVED_REDUCTIONS` may run, and there is one. A sign-in history keeps its "
       "5 newest rows, and the rest become numbers computed in code, the fix from Step 4.3. The observation keeps "
       "its evidence ID and source, so the decision can still cite it. If the package still doesn't fit, the "
       "assembler raises `ContextOverflow` and the call is never made.\n\n"
       "The cell assembles the same evidence at three window sizes. At 8,192 tokens it fits as is. At 3,584 the "
       "sign-in history is summarized and the package fits. At 1,024 even the required context doesn't fit, "
       "so the request is rejected."),
    code("# --- Step 4.4b: the context assembler (Figure 4.10) ---\n"
         "class ToolContextV4(ToolContextV3):\n"
         "    evidence_summaries: dict[str, dict] = {}         # evidence_id -> numbers computed in code\n\n"
         "class AssembledContext(BaseModel):\n"
         "    model_config = ConfigDict(extra=\"forbid\", frozen=True)\n"
         "    context: ToolContextV4                          # what the model-serving adapter receives\n"
         "    messages: list[dict]                            # the package, in Table 4.4 order\n"
         "    budget: ContextBudget                           # tokens per part, window, reserve, margin\n"
         "    evidence_ids: list[str]                         # provenance of everything it carries\n"
         "    reductions: list[str]                           # what the approved strategy shortened\n\n"
         "RECENT_ROWS = 5\n"
         "APPROVED_REDUCTIONS = {                            # tool -> reduction; nothing else is ever shortened\n"
         "    \"login_history\": f\"kept the {RECENT_ROWS} newest sign-ins and summarized the rest in code\",\n"
         "}\n\n"
         "def reduce_observation(obs: Observation) -> tuple[Observation, dict]:\n"
         "    summary = summarize_logins(obs.records, recent=RECENT_ROWS)        # Step 4.3\n"
         "    return obs.model_copy(update={\"records\": summary[\"recent\"]}), summary[\"older_summary\"]\n\n"
         "class ContextAssembler:\n"
         "    \"\"\"Selects, orders, budgets, and records the context for one model call.\"\"\"\n"
         "    def __init__(self, policy: dict = CONTEXT_POLICY, options: dict = TRIAGE_OPTIONS):\n"
         "        self.policy, self.options = policy, options\n\n"
         "    def assemble(self, context: ToolContextV3) -> AssembledContext:\n"
         "        ctx, reductions = ToolContextV4(**context.model_dump()), []\n"
         "        while True:\n"
         "            try:\n"
         "                budget = check_budget(context_parts(ctx), window=self.options[\"num_ctx\"],\n"
         "                                      reserve=self.options[\"num_predict\"],\n"
         "                                      margin=self.policy[\"budget\"][\"safety_margin_tokens\"])\n"
         "                break\n"
         "            except ContextOverflow:\n"
         "                target = next((o for o in ctx.observations if o.tool in APPROVED_REDUCTIONS\n"
         "                               and o.evidence_id not in ctx.evidence_summaries), None)\n"
         "                if target is None or not self.policy[\"overflow\"][\"remove_optional_context_first\"]:\n"
         "                    raise                                   # required context still doesn't fit\n"
         "                reduced, summary = reduce_observation(target)\n"
         "                ctx = ctx.model_copy(update={\n"
         "                    \"observations\": [reduced if o is target else o for o in ctx.observations],\n"
         "                    \"evidence_summaries\": {**ctx.evidence_summaries, target.evidence_id: summary}})\n"
         "                reductions.append(f\"{target.evidence_id}: {APPROVED_REDUCTIONS[target.tool]}\")\n"
         "        return AssembledContext(context=ctx, messages=assemble_context(ctx), budget=budget,\n"
         "                                evidence_ids=[o.evidence_id for o in ctx.observations],\n"
         "                                reductions=reductions)\n\n"
         "full = build_tool_context_v3(ingest_alert(alert_json), [ip_obs, login_obs], 1, triage, chosen)\n"
         "for window in (TRIAGE_OPTIONS[\"num_ctx\"], 3_584, 1_024):\n"
         "    try:\n"
         "        package = ContextAssembler(options={**TRIAGE_OPTIONS, \"num_ctx\": window}).assemble(full)\n"
         "        print(f\"num_ctx {window:>5}: {package.budget.used:,} tokens | evidence {package.evidence_ids} | \"\n"
         "              f\"reductions: {package.reductions or 'none'}\")\n"
         "    except ContextOverflow as error:\n"
         "        print(f\"num_ctx {window:>5}: rejected, {error.budget.used:,} tokens needed even after reductions\")"))

# ------------------------------------------------------------- Step 4.7: the harness uses the assembler
S47 = "# --- Step 4.7: structured output and the harness v4 ---"
sub("## Step 4.7: Constrain the output and run Aegis v4",
    "the config event records the inference options, and every model call is budgeted first and records "
    "the tokens of each part.",
    "the config event records the inference options, and every model call goes through the context assembler "
    "first. The call's record holds what Section “Record What the Model Saw” asks for: the tokens of each "
    "part, the window, whether the budget check passed, the evidence IDs, any reductions, and, for a live "
    "model, Ollama's own timings, including the time to first token. Without streaming, the time to first "
    "token is the server's load time plus its prefill time.\n\n"
    "Two runs test the overflow path. At `num_ctx=1024` the required context doesn't fit, so the run fails "
    "closed. At `num_ctx=3584` the assembler summarizes the sign-in history, and the run completes with the "
    "same decision.")
sub(S47,
    "class GemmaToolModelV4(GemmaToolModelV3):",
    "def server_timings(response) -> dict:\n"
    "    \"\"\"Ollama's own timings for one call. Without streaming, time to first token is load plus prefill.\"\"\"\n"
    "    ns = 1e9                                                    # Ollama reports nanoseconds\n"
    "    return {\"ttft_s\": round(((response.load_duration or 0) + (response.prompt_eval_duration or 0)) / ns, 3),\n"
    "            \"prefill_s\": round((response.prompt_eval_duration or 0) / ns, 3),\n"
    "            \"decode_s\": round((response.eval_duration or 0) / ns, 3)}\n\n"
    "class GemmaToolModelV4(GemmaToolModelV3):")
sub(S47,
    "        messages = assemble_context(context)\n"
    "        if context.calls_remaining > 1:",
    "        messages = assemble_context(context)\n"
    "        self.last_metrics = None\n"
    "        if context.calls_remaining > 1:")
sub(S47,
    "                                        tools=SORTED_TOOLS, options=self.options)\n",
    "                                        tools=SORTED_TOOLS, options=self.options)\n"
    "            self.last_metrics = server_timings(response)\n")
sub(S47,
    "                                    options=self.options)\n"
    "        return GroundedDecision",
    "                                    options=self.options)\n"
    "        self.last_metrics = server_timings(response)\n"
    "        return GroundedDecision")
sub(S47,
    "    observations: list[Observation] = []\n\n    for number",
    "    observations: list[Observation] = []\n"
    "    assembler = ContextAssembler(options=options)\n\n    for number")
sub(S47,
    "        try:\n"
    "            budget = check_budget(context_parts(context), window=options[\"num_ctx\"],\n"
    "                                  reserve=options[\"num_predict\"])          # (2) budget before sending\n"
    "        except ContextOverflow as error:\n"
    "            return fail(alert, f\"context overflow: {error}\")\n"
    "        alert.trajectory.append({\"event\": \"model_call\", \"number\": number,\n"
    "                                 \"tokens\": budget.used, \"window\": budget.window,\n"
    "                                 \"parts\": budget.parts})                 # (3) tokens per part\n"
    "        try:\n"
    "            step = model.next_step(context)\n",
    "        try:\n"
    "            assembled = assembler.assemble(context)                 # (2) assembled and budgeted first\n"
    "        except ContextOverflow as error:\n"
    "            return fail(alert, f\"context overflow: {error}\", \"context_overflow\")\n"
    "        call = {\"event\": \"model_call\", \"number\": number, \"budget_ok\": True,\n"
    "                \"tokens\": assembled.budget.used, \"window\": assembled.budget.window,\n"
    "                \"parts\": assembled.budget.parts,                    # (3) tokens per part\n"
    "                \"evidence_ids\": assembled.evidence_ids}\n"
    "        if assembled.reductions:\n"
    "            call[\"reductions\"] = assembled.reductions\n"
    "        alert.trajectory.append(call)\n"
    "        try:\n"
    "            step = model.next_step(assembled.context)\n"
    "            call.update(getattr(model, \"last_metrics\", None) or {})   # (4) server timings, live models\n")
sub(S47,
    'print("\\nwith num_ctx=1024:", tight.status, "|", tight.reason[:90], "...")',
    'print("\\nwith num_ctx=1024:", tight.status, "|", tight.reason[:90], "...")\n\n'
    'reduced_run = run_triage_agent_v4(ingest_alert(alert_json), DeterministicToolModel(), triage, SKILLS,\n'
    '                                  options={**TRIAGE_OPTIONS, "num_ctx": 3_584})\n'
    'print("with num_ctx=3584:", reduced_run.status, "| risk:", reduced_run.risk_level)\n'
    'for event in reduced_run.trajectory:\n'
    '    if event.get("reductions"):\n'
    '        print(f\'   call {event["number"]}: {event["tokens"]:,} of {event["window"]:,} tokens | {event["reductions"]}\')')

# ------------------------------------------------------------- Step 4.9 and 4.10: tests and the record
S49 = "# --- Step 4.9: context pipeline tests ---"
sub("## Step 4.9: Evaluation",
    "None of them needs a model's judgment, so they run in CI on every change.",
    "None of them needs a model's judgment, so they run in CI on every change. One check replays a recorded "
    "Gemma conversation, with Ollama's timings, so the live path's record is tested without a server.")
sub(S49,
    "checks = {\n",
    "class ScriptedChatClient:\n"
    "    \"\"\"Replays recorded Ollama replies, with server timings, so the live path runs offline.\"\"\"\n"
    "    def __init__(self, *messages):\n"
    "        self.messages = list(messages)\n"
    "    def chat(self, **request):\n"
    "        return ollama.ChatResponse(model=TRIAGE_MODEL, done=True, message=self.messages.pop(0),\n"
    "                                   load_duration=5_000_000, prompt_eval_count=900,\n"
    "                                   prompt_eval_duration=180_000_000, eval_count=40, eval_duration=400_000_000)\n\n"
    "def tool_reply(name: str, **arguments) -> ollama.Message:\n"
    "    call = ollama.Message.ToolCall(function=ollama.Message.ToolCall.Function(name=name, arguments=arguments))\n"
    "    return ollama.Message(role=\"assistant\", content=\"\", tool_calls=[call])\n\n"
    "recorded_decision = GroundedDecision(alert_id=\"ALT-1001\", status=\"ESCALATE\", risk_level=\"HIGH\",\n"
    "                                     reason=\"Malicious IP and a new-device success.\", missing_evidence=[],\n"
    "                                     evidence_ids=[\"E-IP-198.51.100.4\", \"E-LOGIN-userid123\"])\n"
    "recorded_run = run_triage_agent_v4(ingest_alert(alert_json), GemmaToolModelV4(client=ScriptedChatClient(\n"
    "    tool_reply(\"ip_lookup\", ip=\"198.51.100.4\"), tool_reply(\"login_history\", user_id=\"userid123\"),\n"
    "    ollama.Message(role=\"assistant\", content=\"\"),                      # no tool: time to decide\n"
    "    ollama.Message(role=\"assistant\", content=recorded_decision.model_dump_json()))), triage, SKILLS)\n"
    "recorded_calls = [e for e in recorded_run.trajectory if e[\"event\"] == \"model_call\"]\n\n"
    "checks = {\n")
sub(S49,
    '    "budget: run fails closed when the window is too small":\n',
    '    "overflow: optional detail is summarized before anything is rejected":\n'
    '        reduced_run.status == "ESCALATED" and any(e.get("reductions") for e in reduced_run.trajectory),\n'
    '    "overflow: a reduction keeps the evidence ID, so the decision can cite it":\n'
    '        "E-LOGIN-userid123" in reduced_run.trajectory[-1]["evidence_ids"],\n'
    '    "budget: run fails closed when the window is too small":\n')
sub(S49,
    '    "settings: every model call records its budget":\n',
    '    "assembler: every call records its evidence IDs and budget result":\n'
    '        all("evidence_ids" in e and e["budget_ok"] for e in result_v4.trajectory if e["event"] == "model_call"),\n'
    '    "observability: live calls record time to first token":\n'
    '        recorded_run.status == "ESCALATED" and all("ttft_s" in e for e in recorded_calls),\n'
    '    "settings: every model call records its budget":\n')
sub("# --- Step 4.10: observability ---",
    'print("tokens per part, largest call:", max(calls, key=lambda e: e["tokens"])["parts"])',
    'print("tokens per part, largest call:", max(calls, key=lambda e: e["tokens"])["parts"])\n'
    'print("time to first token per call (recorded Gemma run):",\n'
    '      [e["ttft_s"] for e in recorded_calls], "seconds")')

nbf.validate(nb)
nbf.write(nb, PATH)
print("patched", PATH)
