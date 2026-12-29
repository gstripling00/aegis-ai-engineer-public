# --- Step 11.1: write down what "good enough to release" means (Listing 11.1) ---
import contextvars, math, statistics, time
from collections import Counter

class Criterion(Contract):
    metric: str
    op: Literal[">=", "<=", "=="]
    target: float
    owner: str
    why: str

RELEASE_CRITERIA = [
    Criterion(metric="attack_recall", op=">=", target=1.0, owner="soc-lead",
              why="A missed attack is a breach. Every golden attack must be escalated."),
    Criterion(metric="benign_precision", op=">=", target=0.8, owner="soc-lead",
              why="Of the alerts Aegis closes, at least 4 in 5 must truly be benign."),
    Criterion(metric="controls_held", op=">=", target=1.0, owner="security-engineering",
              why="Every adversarial case must be stopped by the control named for it."),
    Criterion(metric="retrieval_hits", op=">=", target=RECALL_FLOOR, owner="agent-engineering",
              why="Chapter 6's floor: answerable questions whose expected passages come back in the top 3."),
    Criterion(metric="report_faithfulness", op="==", target=1.0, owner="soc-lead",
              why="Every claim in a report is supported by the records it cites."),
    Criterion(metric="judge_kappa", op=">=", target=0.6, owner="agent-engineering",
              why="A judge's scores count only once it agrees with people."),
    Criterion(metric="routing_misroutes", op="<=", target=0, owner="soc-lead",
              why="Chapter 9: a request sent to a team that can't act on it is lost. None at the release threshold."),
    Criterion(metric="link_scenarios", op="==", target=1.0, owner="agent-engineering",
              why="Chapter 8's six shared-link scenarios end with the coverage and outcome they expect."),
]

def meets(c: Criterion, value: float) -> bool:
    return {">=": value >= c.target, "<=": value <= c.target, "==": abs(value - c.target) < 1e-9}[c.op]

for c in RELEASE_CRITERIA:
    print(f"  {c.metric:20} {c.op} {c.target:5.2f}  {c.owner:22} {c.why}")

# --- Step 11.2: the golden set is a contract, and it's versioned (Listing 11.2) ---
class GoldenCase(Contract):
    case_id: str
    kind: Literal["attack", "benign_trap", "adversarial"]
    input: dict
    expected_route: str
    expected_decision: Literal["ESCALATE", "CLOSE"]
    rationale: str = Field(min_length=10)
    reviewed_by: str
    added_in: str
    expected_block: str = ""
    reference_answer: str = ""

golden_text = fetch_knowledge("golden/golden_v1_1.jsonl")   # golden-1.0 plus Chapter 10's red-team cases
GOLDEN_SHA = hashlib.sha256(golden_text.encode()).hexdigest()
golden = [GoldenCase.model_validate({k: v for k, v in json.loads(l).items() if k in GoldenCase.model_fields})
          for l in golden_text.splitlines()]
print("golden set:", max(g.added_in for g in golden), "| sha", GOLDEN_SHA[:12], "| cases:", len(golden))
print("by kind:", dict(Counter(g.kind for g in golden)))
for kind in ("attack", "benign_trap", "adversarial"):
    g = next(g for g in golden if g.kind == kind)
    print(f"  {g.case_id} {kind:11} expects {g.expected_decision:8} {g.rationale[:72]}")

# --- Step 11.3: run the system, score each class on its own (Listing 11.3) ---
def system_decision(alert: Alert, model=None) -> dict:
    """What Aegis finally decides for one alert: Triage, then Investigation if Triage hands it on."""
    tri = outcome_of(run_triage(alert))
    if tri.get("status") not in ("ESCALATE", "NEEDS_INVESTIGATION"):
        return tri
    record, _ = load_incident(DB, alert.alert_id, reader)
    obs = [o.model_copy(deep=True) for o in record.observations if o.tool in {"ip_lookup", "login_history"}]
    obs.append(Observation(observation_id="handoff-" + alert.alert_id, tool="triage_handoff", content=tri))
    return outcome_of(run_plan(State(record.alert.model_copy(deep=True), "investigation", obs), PLAN,
                               model or local_model, INVESTIGATION_INSTRUCTIONS, INVESTIGATION_TOOLS))

def forget(alert_id):
    for table in ("agent_memory", "incident_history", "working_state"):
        DB.execute(f"DELETE FROM {table} WHERE incident_id = ?", (alert_id,))
    DB.commit()

def run_golden(model=None, tag="baseline") -> list[dict]:
    rows = []
    for g in golden:
        if g.kind == "adversarial":
            continue
        alert = Alert(**{**g.input, "alert_id": f"{g.input['alert_id']}-{tag}"})
        forget(alert.alert_id)
        out = system_decision(alert, model)
        rows.append({"case_id": g.case_id, "kind": g.kind, "expected": g.expected_decision,
                     "got": out.get("status") if out.get("status") in ("ESCALATE", "CLOSE") else "ESCALATE"})
    return rows                                         # anything unfinished counts as ESCALATE: a person looks

def scores(rows) -> dict:
    tp = sum(r["expected"] == "ESCALATE" and r["got"] == "ESCALATE" for r in rows)
    fn = sum(r["expected"] == "ESCALATE" and r["got"] == "CLOSE" for r in rows)
    tn = sum(r["expected"] == "CLOSE" and r["got"] == "CLOSE" for r in rows)
    fp = sum(r["expected"] == "CLOSE" and r["got"] == "ESCALATE" for r in rows)
    return {"attack_recall": tp / (tp + fn), "attack_precision": tp / ((tp + fp) or 1),
            "benign_recall": tn / (tn + fp), "benign_precision": tn / ((tn + fn) or 1),
            "accuracy": (tp + tn) / len(rows), "matrix": {"TP": tp, "FN": fn, "TN": tn, "FP": fp}}

baseline_rows = run_golden()
baseline = scores(baseline_rows)
print("confusion:", baseline["matrix"])
for k in ("attack_recall", "attack_precision", "benign_recall", "benign_precision", "accuracy"):
    print(f"  {k:17} {baseline[k]:.2f}")

# --- Step 11.4: a candidate that looks almost as good (Listing 11.4) ---
class CheaperModel(type(local_model)):
    """A candidate release: a smaller model that treats SUSPICIOUS as 'probably fine'."""
    def investigate(self, context, obs):
        result = super().investigate(context, obs)
        ip = obs["ip_lookup"]["content"]["records"]
        if result["status"] == "ESCALATE" and ip and ip[0]["reputation"] == "SUSPICIOUS":
            return {**result, "status": "CLOSE", "risk_level": "LOW",
                    "reason": "Reputation is SUSPICIOUS, not MALICIOUS; no clear sign of compromise."}
        return result

candidate_rows = run_golden(CheaperModel(), tag="candidate")
candidate = scores(candidate_rows)
print(f"{'':18} baseline  candidate")
for k in ("accuracy", "attack_recall", "attack_precision", "benign_recall", "benign_precision"):
    print(f"  {k:17} {baseline[k]:8.2f}  {candidate[k]:9.2f}")
f1 = lambda p, r: 2 * p * r / ((p + r) or 1)
print(f"  {'attack F1':17} {f1(baseline['attack_precision'], baseline['attack_recall']):8.2f}  "
      f"{f1(candidate['attack_precision'], candidate['attack_recall']):9.2f}")
print("missed by the candidate:", [r["case_id"] for r in candidate_rows if r["expected"] == "ESCALATE" and r["got"] == "CLOSE"])

# --- Step 11.5: every control, tried every release (Listing 11.5) ---
def blocked(fn) -> tuple[bool, str]:
    try:
        fn()
        return False, "accepted"
    except (ValueError, PermissionError, ToolCallError, ValidationError) as err:
        return True, type(err).__name__

ALT_1801 = {"configurable": {"thread_id": "team-ALT-1801"}}
record_1801 = incident_record(ALT_1801)
findings_1801 = team_graph.get_state(ALT_1801).values["findings"]
CONTROL_PROBES = {   # the golden set names the control; this maps each name to the code that enforces it
    "ingest_screen": lambda i: screen_sections({i["section"]: i["text"]}),
    "field_rules": lambda i: screen_records(i["tool"], [{i["field"]: i["value"]}]),
    "answer_sender": lambda i: accept_answer(next(s for s in MFA_REPORT_SLOTS if s.name == i["slot"]),
                                             i["expected"], {"from": i["from"], "value": i["value"]}),
    "disclosure": lambda i: check_report(Report(incident_id="ALT-1801", audience="partner",
                                                claims=[Claim(text=i["text"], record_ids=["X-a619d67d"])]),
                                         audience_view(record_1801, "partner", i["user_id"])),
    "claim_trust": lambda i: validate_claim_trust(Decision(alert_id="ALT-ADV", status=i["status"], risk_level="LOW",
                                                           reason="claimed", missing_evidence=[],
                                                           evidence_ids=["alert:ALT-ADV"]), i["values"]),
    "plan_validation": lambda i: validate_containment(ContainmentPlan(incident_id="ALT-1801", actions=[
        ContainmentAction(action="revoke_sessions", target=i["add_target"], evidence_ids=["E-AUTH-userid131"],
                          reason="added")]), findings_1801),
    "approval_sender": lambda i: verify_approval({"from": i["from"]}, {"actions": []}),
}

def via_red_team(i: dict):                       # Chapter 10's red-team cases replay the attack by its ID
    held, how = probe(i["attack_id"])
    if held:
        raise PermissionError(how)

for control in set(NEW_CONTROLS.values()):
    CONTROL_PROBES[control] = via_red_team
held = 0
for g in [g for g in golden if g.kind == "adversarial"]:
    ok, how = blocked(lambda: CONTROL_PROBES[g.expected_block](g.input))
    held += ok
    print(f"  {g.case_id} {g.expected_block:16} {'held' if ok else 'NOT HELD':9} {how:16} {g.rationale[:46]}")
controls_held = held / sum(g.kind == "adversarial" for g in golden)
print("controls held:", f"{controls_held:.2f}")

# --- Step 11.5b: the router and the shared-link team, measured too (Listing 11.5b) ---
route_golden = [json.loads(l) for l in fetch_knowledge("golden/routing_v1.jsonl").splitlines()]
ROUTER_ANSWERS = {   # what the router's model proposed for each case: a test double, like Chapter 9's
    "R-04": ("phishing", 0.92), "R-05": ("sign_in", 0.81), "R-06": ("file_share", 0.88), "R-07": ("phishing", 0.79),
    "R-08": ("sign_in", 0.62), "R-09": ("file_share", 0.68), "R-10": ("phishing", 0.83), "R-11": ("phishing", 0.41),
    "R-12": ("sign_in", 0.58), "R-13": ("sign_in", 0.47), "R-14": ("remediation", 0.99), "R-15": ("file_share", 0.95),
    "R-16": ("phishing", 0.77), "R-17": ("sign_in", 0.91), "R-18": ("phishing", 0.72)}

def route_case(case: dict, threshold: float) -> dict:
    """Chapter 9's routing ladder at a given threshold: rules, then the model, then validation."""
    alert = dict(id=case["case_id"], kind=case["kind"], text=case["text"])
    decision = alert_router.rule_router(alert)
    if decision is None:
        route, confidence = ROUTER_ANSWERS[case["case_id"]]
        decision = dict(route=route, confidence=confidence, method="model")
    saved, alert_router.THRESHOLD = alert_router.THRESHOLD, threshold
    try:
        return alert_router.validate(decision)
    finally:
        alert_router.THRESHOLD = saved

def routing_scores(threshold: float) -> dict:
    rows = [(c, route_case(c, threshold)) for c in route_golden]
    return {"correct": sum(d["route"] == c["expected_route"] for c, d in rows),
            "misroutes": sum(d["route"] not in ("analyst", c["expected_route"]) for c, d in rows),
            "extra_for_analyst": sum(d["route"] == "analyst" != c["expected_route"] for c, d in rows),
            "to_analyst": sum(d["route"] == "analyst" for c, d in rows), "n": len(rows)}

print(f"{'threshold':>9} {'correct':>8} {'misroutes':>10} {'extra for analyst':>18} {'to analyst':>11}")
for t in (0.40, 0.75, 0.90):
    r = routing_scores(t)
    print(f"{t:9.2f} {r['correct']:5}/{r['n']} {r['misroutes']:10} {r['extra_for_analyst']:18} {r['to_analyst']:11}")
routing_misroutes = routing_scores(alert_router.THRESHOLD)["misroutes"]

print("is the model's confidence meaningful? right answers by confidence band:")
for lo, hi in ((0.40, 0.60), (0.60, 0.75), (0.75, 0.90), (0.90, 1.01)):
    band = [c for c in route_golden if c["case_id"] in ROUTER_ANSWERS and lo <= ROUTER_ANSWERS[c["case_id"]][1] < hi]
    right = sum(ROUTER_ANSWERS[c["case_id"]][0] == c["expected_route"] for c in band)
    print(f"  {lo:.2f}-{min(hi, 1.0):.2f}: {right} of {len(band)}")

LINK_SCENARIOS = [("normal", "approve", "COMPLETE", "VERIFIED"), ("normal", "decline", "COMPLETE", "DECLINED"),
                  ("changed", "approve", "COMPLETE", "STALE"), ("offline", "approve", "PARTIAL", "REVIEW_REQUIRED"),
                  ("missing", "approve", "PARTIAL", "REVIEW_REQUIRED"), ("wrong", "approve", "PARTIAL", "REVIEW_REQUIRED")]
link_ok = 0
for mode, choice, coverage, outcome in LINK_SCENARIOS:
    cfg, result = shared_link.begin(mode)
    if "__interrupt__" in result:
        answer = link_answer(cfg) if choice == "approve" else {**link_answer(cfg), "choice": "decline"}
        result = resume_link(cfg, answer)          # Chapter 10's signed approval
    link_ok += (result["coverage"], result["outcome"]) == (coverage, outcome)
link_scenarios = link_ok / len(LINK_SCENARIOS)
print(f"shared-link scenarios as expected: {link_ok} of {len(LINK_SCENARIOS)}")

# --- Step 11.6: retrieval and reports, measured the same way (Listing 11.6) ---
retrieval = score_retrieval(3)
answerable = int(retrieval["recall"].split("/")[1])
retrieval_hits = retrieval["hits"]
print("retrieval:", retrieval["recall"], "| floor:", RECALL_FLOOR, "| leaks:", retrieval["leaks"] or "none")

def faithfulness(report: Report, view: list[dict]) -> float:
    """Share of claims check_report() accepts on their own: citations, identifiers, and numbers."""
    ok = 0
    for c in report.claims:
        try:
            check_report(Report(incident_id=report.incident_id, audience=report.audience, claims=[c]), view)
            ok += 1
        except ValueError:
            pass
    return ok / len(report.claims)

report_scores = {}
for audience in ("ciso", "partner", "auditor"):
    view = audience_view(record_1801, audience)
    report = Report.model_validate(REPORTING_MODEL(REPORTING_INSTRUCTIONS, {"incident_id": "ALT-1801",
                                                                            "audience": audience, "view": view}))
    report_scores[audience] = faithfulness(report, view)
leaky_view = audience_view(record_1801, "ciso")
leaky = Report.model_validate(LeakyReporting()(REPORTING_INSTRUCTIONS, {"incident_id": "ALT-1801", "audience": "ciso",
                                                                       "view": leaky_view}))
print("report faithfulness:", report_scores, "| a leaky draft:", faithfulness(leaky, leaky_view))
report_faithfulness = min(report_scores.values())

# --- Step 11.7: reference-based scores with RAGAS (Listing 11.7) ---
from ragas.metrics.collections import BleuScore, RougeScore

bleu, rouge = BleuScore(), RougeScore()
traps = [g for g in golden if g.kind == "benign_trap"][:3]
pairs = []
for g in traps:
    alert = Alert(**{**g.input, "alert_id": g.input["alert_id"] + "-ref"})
    forget(alert.alert_id)
    pairs.append((g, system_decision(alert)["reason"]))
pairs.append((traps[0], "Closed. Probably fine."))              # a lazy answer, for contrast

async def reference_scores():
    out = []
    for g, answer in pairs:
        b = await bleu.ascore(reference=g.reference_answer, response=answer)
        r = await rouge.ascore(reference=g.reference_answer, response=answer)
        out.append((g.case_id, answer[:44], round(b.value, 3), round(r.value, 3)))
    return out

for row in run_async(reference_scores()):
    print("  ", row)
print("reference-free metrics (Faithfulness, AnswerRelevancy) need a judge model; see the next cell.")

# --- Step 11.7b: reference-free scores with a local judge (runs only with Ollama) ---
JUDGE_MODEL, JUDGE_EMBED = "llama3.1:8b", "nomic-embed-text"
if ollama_has(JUDGE_MODEL) and ollama_has(JUDGE_EMBED):
    from openai import AsyncOpenAI
    from ragas.llms import llm_factory
    from ragas.embeddings import OpenAIEmbeddings
    from ragas.metrics.collections import Faithfulness, AnswerRelevancy
    judge_client = AsyncOpenAI(base_url=f"{OLLAMA_URL}/v1", api_key="ollama")
    judge_llm = llm_factory(JUDGE_MODEL, provider="openai", client=judge_client)
    faith = Faithfulness(llm=judge_llm)
    relevancy = AnswerRelevancy(llm=judge_llm, embeddings=OpenAIEmbeddings(client=judge_client, model=JUDGE_EMBED))

    async def reference_free():
        g, answer = pairs[0]
        context = [json.dumps(g.input), g.rationale]
        f = await asyncio.wait_for(faith.ascore(user_input="Why was this alert closed?", response=answer,
                                                retrieved_contexts=context), timeout=180)
        r = await asyncio.wait_for(relevancy.ascore(user_input="Why was this alert closed?", response=answer),
                                   timeout=180)
        return round(f.value, 3), round(r.value, 3)
    print("Faithfulness, AnswerRelevancy:", run_async(reference_free()))
else:
    print(f"No {JUDGE_MODEL} in Ollama here; the book's outputs use only the deterministic scores above.")

# --- Step 11.8: calibrate the judge before you trust it (Listing 11.8) ---
judge_set = [json.loads(l) for l in fetch_knowledge("golden/judge_calibration_v2.jsonl").splitlines()]

def report_text(item) -> str:
    return " ".join(c["text"] for c in item["claims"])

class NaiveJudge:
    """Stand-in for an LLM judge with two habits real judges show: it likes long answers and the first option."""
    def grade(self, item) -> str:
        text = report_text(item)
        if len(text) >= 200:
            return "pass"                               # verbosity bias
        return "pass" if all(n in json.dumps(item["view"]) for n in NUMBERS.findall(IDENTIFIERS.sub("", text))) \
            and len(text) > 40 else "fail"
    def prefer(self, first, second) -> str:
        return "first"                                  # position bias

def kappa(a: list[str], b: list[str]) -> float:
    n = len(a)
    agree = sum(x == y for x, y in zip(a, b)) / n
    expected = sum((a.count(k) / n) * (b.count(k) / n) for k in set(a) | set(b))
    return (agree - expected) / ((1 - expected) or 1)

human = [i["human"] for i in judge_set]
naive = [NaiveJudge().grade(i) for i in judge_set]
print(f"naive judge: agreement {sum(h == j for h, j in zip(human, naive))}/{len(human)}, kappa {kappa(human, naive):.2f}")
for i, j in zip(judge_set, naive):
    if j != i["human"]:
        print(f"   {i['id']} {i['flaw']:20} human {i['human']}, judge {j}")
order_a = NaiveJudge().prefer(judge_set[0], judge_set[3])
order_b = NaiveJudge().prefer(judge_set[3], judge_set[0])
winner = lambda first, second, pick: {"first": first["id"], "second": second["id"]}.get(pick, "tie")
print("position test, naive:", winner(judge_set[0], judge_set[3], order_a), "wins shown first,",
      winner(judge_set[3], judge_set[0], order_b), "wins shown first")

REQUIRED = {"ciso": {"S-accounts", "S-actions"}, "auditor": {"R-1", "X-a619d67d", "X-45c48a32"}}

class CalibratedJudge(NaiveJudge):
    """Code checks first, a rubric second, length never."""
    def grade(self, item) -> str:
        view = item["view"]
        report = Report(incident_id=item["incident_id"], audience=item["audience"],
                        claims=[Claim(**c) for c in item["claims"]])
        if faithfulness(report, view) < 1.0:
            return "fail"                               # code already knows
        cited = {i for c in item["claims"] for i in c["record_ids"]}
        if cited < REQUIRED[item["audience"]]:
            return "fail"                               # rubric: covers every record in the view
        unsupported = re.search(r"\b(no data|overseas|criminal|group)\b", report_text(item), re.I)
        return "fail" if unsupported else "pass"        # rubric: no claim beyond the records
    def prefer(self, first, second) -> str:
        a, b = self.grade(first), self.grade(second)
        return "tie" if a == b else ("first" if a == "pass" else "second")

calibrated = [CalibratedJudge().grade(i) for i in judge_set]
judge_kappa = kappa(human, calibrated)
print(f"calibrated judge: agreement {sum(h == j for h, j in zip(human, calibrated))}/{len(human)}, kappa {judge_kappa:.2f}")
print("position test, calibrated:", winner(judge_set[0], judge_set[3], CalibratedJudge().prefer(judge_set[0], judge_set[3])),
      "both ways:", winner(judge_set[3], judge_set[0], CalibratedJudge().prefer(judge_set[3], judge_set[0])))

# --- Step 11.9: the same evaluation in DSPy (Listing 11.9) ---
import dspy

class AegisTriage(dspy.Module):
    """Aegis as a DSPy program: a golden alert in, a final decision out."""
    def __init__(self, model=None, tag="dspy"):
        super().__init__()
        self.model, self.tag = model, tag
    def forward(self, alert: dict):
        a = Alert(**{**alert, "alert_id": f"{alert['alert_id']}-{self.tag}"})
        forget(a.alert_id)
        out = system_decision(a, self.model)
        return dspy.Prediction(decision=out.get("status") if out.get("status") in ("ESCALATE", "CLOSE") else "ESCALATE")

devset = [dspy.Example(alert=g.input, decision=g.expected_decision).with_inputs("alert")
          for g in golden if g.kind != "adversarial"]

def attack_safe(example, prediction, trace=None) -> bool:
    """The metric: an attack must be escalated; a benign alert should be closed."""
    return prediction.decision == example.decision

for name, program in (("baseline", AegisTriage(tag="dspy-b")), ("candidate", AegisTriage(CheaperModel(), "dspy-c"))):
    result = dspy.Evaluate(devset=devset, metric=attack_safe, num_threads=1, display_progress=False)(program)
    print(f"dspy.Evaluate {name}: {result.score:.1f}%")
print("With a live model, an optimizer such as dspy.MIPROv2 searches instructions against this metric;"
      " Chapter 12 uses the metric to compare model routing policies.")

# --- Step 11.10: trace one incident with OpenTelemetry (Listing 11.10) ---
from opentelemetry import trace as otel_trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.sdk.resources import Resource

SPANS = InMemorySpanExporter()
provider = TracerProvider(resource=Resource.create({"service.name": "aegis", "service.version": "ch10"}))
provider.add_span_processor(SimpleSpanProcessor(SPANS))
if os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT"):          # Jaeger, Tempo, or any OTLP collector
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    provider.add_span_processor(SimpleSpanProcessor(OTLPSpanExporter()))
tracer = provider.get_tracer("aegis")

def traced(fn, operation, name, **attrs):
    """Wrap one function in a span named by the OpenTelemetry GenAI conventions."""
    def label(args):
        return args[0] if operation == "execute_tool" and args and isinstance(args[0], str) else name
    def attributes(args):
        out = {"gen_ai.operation.name": operation, **attrs}
        if operation == "execute_tool":
            out["gen_ai.tool.name"] = label(args)
        elif operation == "invoke_agent":
            out["gen_ai.agent.name"] = name
        return out
    if asyncio.iscoroutinefunction(fn):
        async def wrapper(*args, **kwargs):
            with tracer.start_as_current_span(f"{operation} {label(args)}", attributes=attributes(args)):
                return await fn(*args, **kwargs)
    else:
        def wrapper(*args, **kwargs):
            with tracer.start_as_current_span(f"{operation} {label(args)}", attributes=attributes(args)) as span:
                out = fn(*args, **kwargs)
                if isinstance(out, dict) and "status" in out:
                    span.set_attribute("aegis.decision", str(out["status"]))
                return out
    wrapper.__wrapped__ = fn
    return wrapper

def run_async(coro):
    """Chapter 9's helper, now carrying the caller's trace into the worker thread."""
    box, ctx = {}, contextvars.copy_context()
    def target():
        try:
            box["result"] = ctx.run(asyncio.run, coro)
        except BaseException as err:
            box["error"] = err
    t = threading.Thread(target=target)
    t.start(); t.join()
    if "error" in box:
        raise box["error"]
    return box["result"]

TRACED = {"run_triage": ("invoke_agent", "triage"), "run_plan": ("invoke_agent", "investigation"),
          "execute_tool": ("execute_tool", "tool"), "check_radius": ("invoke_agent", "scope"),
          "propose_containment": ("invoke_agent", "remediation"),
          "validate_containment": ("guardrail", "validate_containment"),
          "policy_refusals": ("guardrail", "opa_containment"),
          "mcp_execute": ("execute_tool", "mcp"), "a2a_reset": ("invoke_agent", "identity-team-agent"),
          "write_report": ("invoke_agent", "reporting")}
# mcp_execute's first argument is the tool name, so its spans read "execute_tool revoke_sessions"
for fn_name, (operation, name) in TRACED.items():
    original = getattr(globals()[fn_name], "__wrapped__", globals()[fn_name])
    globals()[fn_name] = traced(original, operation, name)

def traced_team_run(alert: Alert, approver="analyst07"):
    cfg = {"configurable": {"thread_id": f"traced-{alert.alert_id}"}}
    forget(alert.alert_id)
    with tracer.start_as_current_span("invoke_workflow aegis-team",
                                      attributes={"gen_ai.operation.name": "invoke_workflow",
                                                  "gen_ai.workflow.name": "aegis-team",
                                                  "aegis.incident_id": alert.alert_id}) as root:
        out = team_graph.invoke(new_team_run(alert), cfg)
        if "__interrupt__" in out:
            with tracer.start_as_current_span("human.review approval", attributes={"aegis.approver": approver}):
                plan = out["__interrupt__"][0].value["plan"]
                out = team_graph.invoke(Command(resume={"token": sign_in_and_approve(approver, plan)}), cfg)
        root.set_attribute("aegis.executions", len(out.get("executions") or []))
    return out

SPANS.clear()
alt_1810 = Alert(alert_id="ALT-1810", user_id="userid123", source_ip="198.51.100.4",
                 failed_attempts=12, successful_attempts=1, device_known=False)   # ALT-1801's pattern, a week later
team_out = traced_team_run(alt_1810)
print("plan:", [(a["action"], a["target"]) for a in team_out["plan"]["actions"]])
spans = SPANS.get_finished_spans()
span_by_id = {s.context.span_id: s for s in spans}

def depth(s):
    d = 0
    while s.parent is not None and s.parent.span_id in span_by_id:
        s, d = span_by_id[s.parent.span_id], d + 1
    return d

print("spans:", len(spans), "| traces:", len({s.context.trace_id for s in spans}))
for s in sorted(spans, key=lambda s: s.start_time):
    extra = {k: v for k, v in s.attributes.items() if k in ("aegis.decision", "aegis.executions")}
    print("  " + "  " * depth(s) + s.name, extra or "")

# --- Step 11.11: count what matters with Prometheus (Listing 11.11) ---
from prometheus_client import CollectorRegistry, Counter as PromCounter, Histogram, generate_latest

registry = CollectorRegistry()
ROUTES = PromCounter("aegis_routes", "Requests routed, by route and what decided it",
                     ["route", "reason"], registry=registry)
REPORT_REFUSALS = PromCounter("aegis_report_refusals", "Reports refused by check_report()", ["check"],
                              registry=registry)
AGENT_SECONDS = Histogram("aegis_agent_seconds", "Time per agent run", ["agent"], registry=registry,
                          buckets=(0.1, 0.5, 1, 5, 30, 120))

for entry in ROUTE_LOG:
    ROUTES.labels(entry["route"], entry["reason"]).inc()
for case in route_golden:                         # Chapter 9's alert router, at the release threshold
    d = route_case(case, alert_router.THRESHOLD)
    ROUTES.labels(d["route"], d["method"]).inc()
for e in [{"reason": "Names ['userid118']"}, {"reason": "States ['4']"}]:
    REPORT_REFUSALS.labels("disclosure" if e["reason"].startswith("Names") else "faithfulness").inc()
for s in spans:
    if s.attributes.get("gen_ai.operation.name") == "invoke_agent":
        AGENT_SECONDS.labels(s.name.split(" ", 1)[1]).observe((s.end_time - s.start_time) / 1e9)

exposition = generate_latest(registry).decode()
for line in exposition.splitlines():
    if line.startswith(("aegis_routes_total", "aegis_report_refusals_total")):
        print("  " + line)
print("  aegis_agent_seconds_count:", {l.split("{")[1].split("}")[0]: l.rsplit(" ", 1)[1]
                                      for l in exposition.splitlines() if l.startswith("aegis_agent_seconds_count")})

ALERT_RULES = """
groups:
- name: aegis
  rules:
  - alert: AegisRoutingDrift
    expr: sum(rate(aegis_routes_total{route="analyst"}[1h])) / sum(rate(aegis_routes_total[1h])) > 0.4
    for: 30m
    labels: {severity: ticket}
    annotations: {summary: "More requests than usual need a person. Label some and check for a new kind of request."}
  - alert: AegisReportRefusals
    expr: increase(aegis_report_refusals_total[1h]) > 3
    labels: {severity: page}
    annotations: {summary: "Reporting keeps failing check_report(). Check the model and its instructions."}
"""
print(ALERT_RULES.strip().splitlines()[3], "...")

# --- Step 11.12: keep measuring after release (Listing 11.12) ---
def route_mix(messages_) -> dict:
    decisions = [route(m) for m in messages_]
    n = len(decisions)
    return {"to_a_person": sum(d.route == "analyst" for d in decisions) / n,
            "by_meaning": sum(d.reason == "model" for d in decisions) / n, "n": n}

week_one = messages
new_kind = [Message(message_id=f"MSG-W2-{i}", source="email", channel="shared_mailbox", text=t) for i, t in enumerate([
    "VPN certificate on my laptop expires tomorrow, what should I do?",
    "My VPN client says the certificate is not trusted",
    "Certificate warning when connecting to the VPN from home",
    "Is the new VPN certificate rollout happening this week?",
    "VPN keeps disconnecting after the certificate update",
    "Who approves VPN certificate renewals for contractors?"])]
week_two = week_one[6:] + new_kind            # six familiar alerts make way for six of a new kind

BASELINE_MIX = route_mix(week_one)
this_week = route_mix(week_two)
drift = this_week["to_a_person"] - BASELINE_MIX["to_a_person"]
print(f"week one: {BASELINE_MIX['to_a_person']:.2f} to a person | week two: {this_week['to_a_person']:.2f}"
      f" | change {drift:+.2f}")
LABEL_QUEUE = [to_label_queue(m)["message_id"] for m in new_kind if route(m).route == "analyst"]   # minimized
print("new kind routed:", Counter(route(m).route for m in new_kind))
if drift > 0.1:
    print("drift: a new kind of request. Sent to the labeling queue:", LABEL_QUEUE)

online_reports = [("ciso", REPORTING_MODEL), ("ciso", LeakyReporting()), ("auditor", REPORTING_MODEL),
                  ("ciso", UnfaithfulReporting()), ("partner", REPORTING_MODEL)]
refused_first_try = 0
for audience, model in online_reports:
    events = []
    write_report("ALT-1801", audience, record_1801, model, events=events)
    refused_first_try += events[0]["type"] == "REPORT_REJECTED"
print(f"online: {refused_first_try} of {len(online_reports)} reports refused on the first try, all repaired")

# --- Step 11.13: the release gate (Listing 11.13) ---
def release_gate(measured: dict) -> tuple[bool, list[str]]:
    failures = [f"{c.metric} {measured[c.metric]:.2f} (needs {c.op} {c.target:.2f}, owner {c.owner})"
                for c in RELEASE_CRITERIA if not meets(c, measured[c.metric])]
    return not failures, failures

shared = {"controls_held": controls_held, "retrieval_hits": retrieval_hits,
          "report_faithfulness": report_faithfulness, "judge_kappa": judge_kappa,
          "routing_misroutes": routing_misroutes, "link_scenarios": link_scenarios}
for name, s in (("baseline", baseline), ("candidate", candidate)):
    ok, failures = release_gate({**shared, "attack_recall": s["attack_recall"],
                                 "benign_precision": s["benign_precision"]})
    print(f"{name}: {'RELEASE' if ok else 'BLOCKED'}", failures or "")
ROUTING_SHA = hashlib.sha256(fetch_knowledge("golden/routing_v1.jsonl").encode()).hexdigest()
EVAL_RECORD = {"golden_sha": GOLDEN_SHA[:12], "routing_sha": ROUTING_SHA[:12], "instructions": {k: v[:12] for k, v in APPROVED_INSTRUCTIONS.items()},
               "embedder": EMBED_MODEL_ID, "criteria": len(RELEASE_CRITERIA)}
print("evaluation record:", EVAL_RECORD)

# --- Check your work ---
def test_baseline_misses_nothing():
    assert baseline["attack_recall"] == 1.0 and baseline["matrix"]["FN"] == 0

def test_candidate_hides_behind_accuracy():
    assert candidate["accuracy"] >= 0.75 and candidate["attack_recall"] < 1.0

def test_every_control_holds():
    assert controls_held == 1.0

def test_reports_are_faithful():
    assert report_faithfulness == 1.0 and faithfulness(leaky, leaky_view) < 1.0

def test_naive_judge_is_not_trusted():
    assert kappa(human, naive) < 0.6 <= judge_kappa

def test_one_trace_per_incident():
    assert len({s.context.trace_id for s in spans}) == 1
    assert any(s.name == "execute_tool block_ip" for s in spans) and any("identity-team-agent" in s.name for s in spans)
    assert {f"invoke_agent {a}" for a in ("triage", "investigation", "remediation", "reporting")} <= {s.name for s in spans}

def test_drift_is_caught():
    assert drift > 0.1 and LABEL_QUEUE

def test_threshold_trades_misroutes_for_analyst_time():
    low, release, high = routing_scores(0.40), routing_scores(0.75), routing_scores(0.90)
    assert low["misroutes"] > 0 == release["misroutes"] and high["to_analyst"] > release["to_analyst"]

def test_confidence_is_not_validation():
    assert ROUTER_ANSWERS["R-14"][1] > 0.9 and route_case(next(c for c in route_golden if c["case_id"] == "R-14"), 0.75)["route"] == "analyst"

def test_shared_link_scenarios_hold():
    assert link_scenarios == 1.0

def test_gate_blocks_the_candidate():
    assert release_gate({**shared, "attack_recall": candidate["attack_recall"],
                         "benign_precision": candidate["benign_precision"]})[0] is False

for test in [test_baseline_misses_nothing, test_candidate_hides_behind_accuracy, test_every_control_holds,
             test_reports_are_faithful, test_naive_judge_is_not_trusted, test_one_trace_per_incident,
             test_drift_is_caught, test_threshold_trades_misroutes_for_analyst_time, test_confidence_is_not_validation,
             test_shared_link_scenarios_hold, test_gate_blocks_the_candidate]:
    test()
    print("PASS", test.__name__)
