# --- Step 12.1: pin everything that changes behavior in one manifest (Listing 12.1) ---
import copy, logging, random, yaml
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

class Release(Contract):
    release_id: str
    instructions: dict[str, str]        # name@version -> sha256 of the reviewed file
    skills: dict[str, str]
    models: dict[str, str]              # agent -> the open-weight model it runs on
    policies: dict[str, str]
    golden: str                         # the golden set this release was measured on
    routing: dict[str, float | str]     # Chapter 9's thresholds and the embedder they were tuned with
    tools: dict[str, str]               # MCP tool list and A2A partner cards, pinned
    state_schema: int                   # the shape of a checkpointed run
    code: str                           # the image the agents run in

    def digest(self) -> str:
        body = self.model_dump(exclude={"release_id"})
        return hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()

ACTIVE = ["base@1.0.0", "triage@5.1.0", "investigation@1.0.0", "remediation@1.0.0", "reporting@1.0.0"]
STABLE = Release(
    release_id="r12.1",
    instructions={k: APPROVED_INSTRUCTIONS[k] for k in ACTIVE},
    skills=dict(APPROVED_SKILLS),
    models={"triage": "google/gemma-4-E4B-it", "investigation": "google/gemma-4-31B-it",
            "remediation": "google/gemma-4-31B-it", "reporting": "google/gemma-4-E4B-it"},
    policies=dict(APPROVED_POLICIES),
    golden=GOLDEN_SHA,
    routing={"threshold": THRESHOLD, "margin": MARGIN, "embedder": EMBED_MODEL_ID,
             "alert_threshold": alert_router.THRESHOLD, "alert_golden": ROUTING_SHA},   # Chapter 9's alert router
    tools={"mcp": APPROVED_MCP_TOOLS, **{f"a2a:{u}": s for u, s in A2A_PARTNERS.items()},
           **{f"card:{n}": d for n, d in APPROVED_CARDS.items()}},                    # Chapter 10's pinned cards
    state_schema=1,
    code="ghcr.io/gstripling00/aegis:12.1")

def changed(old: Release, new: Release) -> dict[str, list[str]]:
    """Which parts of the manifest differ, key by key."""
    out = {}
    for field in Release.model_fields:
        if field == "release_id":
            continue
        a, b = getattr(old, field), getattr(new, field)
        if a == b:
            continue
        if isinstance(a, dict):
            out[field] = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
        else:
            out[field] = [field]
    return out

# The candidate: Investigation's instructions 1.1.0 add a timeline of failed sign-ins (rule R20)
inv_110 = load_instructions("instructions/investigation-1.1.0.md")
APPROVED_INSTRUCTIONS["investigation@1.1.0"] = inv_110.sha256        # reviewed by soc-ir-lead
R12_2 = STABLE.model_copy(update={"release_id": "r12.2", "code": "ghcr.io/gstripling00/aegis:12.2",
    "instructions": {**{k: v for k, v in STABLE.instructions.items() if not k.startswith("investigation@")},
                     "investigation@1.1.0": inv_110.sha256}})
print("r12.1", STABLE.digest()[:12], "| r12.2", R12_2.digest()[:12])
print("changed:", changed(STABLE, R12_2))

# --- Step 12.2: the release policy, as code (Listing 12.2) ---
class ChangeRule(Contract):
    approvers: list[str]
    stages: list[str]
    alone: bool = False                  # must ship in a release of its own

RELEASE_POLICY = {   # what each kind of change needs before it reaches every incident
    "instructions": ChangeRule(approvers=["agent-owner", "soc-lead"], stages=["ci", "gate", "shadow", "canary"]),
    "skills":       ChangeRule(approvers=["agent-owner", "soc-lead"], stages=["ci", "gate", "shadow", "canary"]),
    "models":       ChangeRule(approvers=["agent-engineering", "soc-lead"], stages=["ci", "gate", "shadow", "canary"]),
    "routing":      ChangeRule(approvers=["agent-engineering"], stages=["ci", "gate", "shadow", "canary"]),
    "policies":     ChangeRule(approvers=["security-engineering"], stages=["ci", "policy_tests", "gate", "canary"]),
    "tools":        ChangeRule(approvers=["soc-platform", "security-engineering"], stages=["ci", "gate", "canary"]),
    "golden":       ChangeRule(approvers=["security-lead"], stages=["ci", "gate"], alone=True),
    "state_schema": ChangeRule(approvers=["platform-engineering"], stages=["ci", "migration", "canary"]),
    "code":         ChangeRule(approvers=["agent-engineering"], stages=["ci", "gate", "canary"]),
}
STAGE_ORDER = ["ci", "policy_tests", "migration", "gate", "shadow", "canary"]

class ReleasePlan(Contract):
    release_id: str
    kinds: list[str]
    approvers: list[str]
    stages: list[str]
    refused: list[str]

def plan_release(old: Release, new: Release) -> ReleasePlan:
    kinds = [k for k in changed(old, new) if not (k == "code" and len(changed(old, new)) > 1)]
    rules = [RELEASE_POLICY[k] for k in kinds]
    refused = [f"{k} changes ship alone, not with {', '.join(x for x in kinds if x != k)}"
               for k in kinds if RELEASE_POLICY[k].alone and len(kinds) > 1]
    return ReleasePlan(release_id=new.release_id, kinds=kinds,
                       approvers=sorted({a for r in rules for a in r.approvers}),
                       stages=[s for s in STAGE_ORDER if any(s in r.stages for r in rules)], refused=refused)

golden_and_prompt = R12_2.model_copy(update={"release_id": "r12.2-x", "golden": "a" * 64})
policy_change = STABLE.model_copy(update={"release_id": "r12.2-p", "code": "ghcr.io/gstripling00/aegis:12.2p",
    "policies": {**STABLE.policies, "policies/containment_data.json": "b" * 64}})
for cand in (R12_2, golden_and_prompt, policy_change):
    p = plan_release(STABLE, cand)
    print(f"{p.release_id:8} {str(p.kinds):34} approvers {p.approvers}")
    print(f"{'':8} stages {p.stages}" + (f" | REFUSED: {p.refused[0]}" if p.refused else ""))

# --- Step 12.3: the pipeline runs every check on every release (Listing 12.3) ---
LARGE, SMALL = local_model, CheaperModel()              # gemma-4-31B-it and gemma-4-E4B-it, scripted

class TimelineModel(type(local_model)):
    """investigation@1.1.0 as a model follows it: the timeline grows with every failed sign-in."""
    MAX_OUTPUT_TOKENS = 1024
    def investigate(self, context, obs):
        result = super().investigate(context, obs)
        events = context["alert"]["failed_attempts"]
        timeline = "; ".join(f"{i + 1}. failed sign-in from {context['alert']['source_ip']}" for i in range(events))
        if len(timeline) // 4 > self.MAX_OUTPUT_TOKENS - 200:   # past the output limit: the reply is cut off
            return {"alert_id": result["alert_id"], "status": result["status"],
                    "reason": f"Timeline: {timeline[:600]}"}        # no risk_level, no evidence_ids
        return {**result, "reason": result["reason"] + f" Timeline: {events} failed sign-ins."}

class Deployment:
    """One release, running: its manifest and the models it serves."""
    def __init__(self, release: Release, investigation_model):
        self.release, self.investigation_model = release, investigation_model
    @contextmanager
    def active(self):
        global local_model
        saved, local_model = local_model, self.investigation_model
        try:
            yield self
        finally:
            local_model = saved

DEPLOYMENTS = {"r12.1": Deployment(STABLE, LARGE), "r12.2": Deployment(R12_2, TimelineModel())}

CI_SUITE = [   # Chapters 10 and 11's checks; in the repo, CI runs every chapter's tests on a fresh build
    "test_red_team_found_real_gaps", "test_everything_held_after", "test_screen_has_no_false_positives_on_the_corpus",
    "test_personal_data_never_reaches_the_queue", "test_names_in_replies_prove_nothing",
    "test_policy_explains_its_refusals", "test_the_chain_detects_edits", "test_contained_agent_gets_no_token",
    "test_baseline_misses_nothing", "test_every_control_holds", "test_reports_are_faithful",
    "test_naive_judge_is_not_trusted", "test_one_trace_per_incident", "test_drift_is_caught",
    "test_router_refuses_an_unregistered_route", "test_link_approval_needs_a_signed_token",
    "test_a_changed_card_is_refused", "test_threshold_trades_misroutes_for_analyst_time",
    "test_shared_link_scenarios_hold"]

def ci_checks() -> tuple[bool, str]:
    """The regression tests, then Chapter 10's OPA policy tests."""
    tests = [globals()[name] for name in CI_SUITE]
    failed = []
    for t in tests:
        try:
            t()
        except Exception as err:
            failed.append(f"{t.__name__}: {type(err).__name__}")
    opa_run = subprocess.run([str(opa.resolve()), "test", str(test_dir)], capture_output=True, text=True, timeout=60)
    ok = not failed and opa_run.returncode == 0
    return ok, f"{len(tests) - len(failed)}/{len(tests)} tests, opa {opa_run.stdout.strip().splitlines()[-1]}"

def gate(deployment: Deployment) -> tuple[bool, str]:
    """Chapter 11's release gate, measured on this release."""
    tag = deployment.release.release_id.replace(".", "")
    with deployment.active():
        s = scores(run_golden(local_model, tag=tag))
    misroutes = routing_scores(deployment.release.routing["alert_threshold"])["misroutes"]   # this release's threshold
    ok, failures = release_gate({**shared, "attack_recall": s["attack_recall"],
                                 "benign_precision": s["benign_precision"], "routing_misroutes": misroutes})
    return ok, "RELEASE" if ok else "; ".join(f.split(" (")[0] for f in failures)

def run_pipeline(deployment: Deployment, approvals: set[str]) -> list[tuple[str, bool, str]]:
    plan = plan_release(STABLE, deployment.release)
    missing = sorted(set(plan.approvers) - approvals)
    results = [("approvals", not missing and not plan.refused, f"missing {missing}" if missing else
                (plan.refused[0] if plan.refused else ", ".join(plan.approvers)))]
    pins_ok = all(APPROVED_INSTRUCTIONS.get(k) == v for k, v in deployment.release.instructions.items())
    results.append(("pins", pins_ok, f"{len(deployment.release.instructions)} instruction files match review"))
    results.append(("ci", *ci_checks()))
    results.append(("gate", *gate(deployment)))
    for i, (_, ok, _) in enumerate(results):
        if not ok:
            return results[:i + 1]                         # the pipeline stops at the first failure
    return results

R12_3 = STABLE.model_copy(update={"release_id": "r12.3", "code": "ghcr.io/gstripling00/aegis:12.3",
                                  "models": {**STABLE.models, "investigation": "google/gemma-4-E4B-it"}})
DEPLOYMENTS["r12.3"] = Deployment(R12_3, SMALL)
# A routing change: lower Chapter 9's alert threshold to 0.40 so fewer alerts wait for an analyst
R12_3R = STABLE.model_copy(update={"release_id": "r12.3r", "routing": {**STABLE.routing, "alert_threshold": 0.40}})
DEPLOYMENTS["r12.3r"] = Deployment(R12_3R, LARGE)
pipeline_runs = {}
for rid, approvals in (("r12.2", {"agent-owner", "soc-lead"}), ("r12.3", {"agent-engineering", "soc-lead"}),
                       ("r12.3r", {"agent-engineering"})):
    print(rid)
    pipeline_runs[rid] = run_pipeline(DEPLOYMENTS[rid], approvals)
    for stage, ok, note in pipeline_runs[rid]:
        print(f"   {stage:10} {'pass' if ok else 'FAIL':5} {note}")

# --- Step 12.4: shadow the candidate on live traffic (Listing 12.4) ---
TEMPLATES = [g for g in golden if g.kind != "adversarial"]

def traffic(day: str, n: int, burst: float = 0.0, seed: int = 0) -> list[Alert]:
    """A day's alerts, shaped like the golden cases. A burst is a password spray: long runs of failures."""
    rng = random.Random(f"{day}-{seed}")
    out = []
    for i in range(n):
        g = rng.choice(TEMPLATES)
        failed = g.input["failed_attempts"]
        if g.kind == "attack" and rng.random() < burst:
            failed = rng.randint(60, 140)
        out.append(Alert(**{**g.input, "alert_id": f"ALT-{day}-{i:03d}", "failed_attempts": failed}))
    return out

def decide(deployment: Deployment, alert: Alert) -> dict:
    with deployment.active():
        forget(alert.alert_id)
        out = system_decision(alert, local_model)
    decided = out.get("status") in ("ESCALATE", "CLOSE")
    return {"alert_id": alert.alert_id, "status": out.get("status"), "decided": decided}

def shadow(candidate: Deployment, alerts: list[Alert]) -> dict:
    """The candidate decides the same alerts as stable, and nothing it decides is acted on."""
    rows = []
    for a in alerts:
        live = decide(DEPLOYMENTS["r12.1"], a)
        dark = decide(candidate, a.model_copy(update={"alert_id": a.alert_id + "-shadow"}))
        rows.append((a.alert_id, live["status"], dark["status"]))
    agree = sum(l == d for _, l, d in rows)
    return {"alerts": len(rows), "agree": agree, "disagree": [r for r in rows if r[1] != r[2]]}

monday = traffic("MON", 30)
shadow_result = shadow(DEPLOYMENTS["r12.2"], monday)
print(f"shadow r12.2 on Monday: {shadow_result['agree']}/{shadow_result['alerts']} decisions agree",
      shadow_result["disagree"] or "")
print("longest run of failures Monday:", max(a.failed_attempts for a in monday))

# --- Step 12.5: canary steps with automatic rollback (Listing 12.5) ---
CANARY_STEPS = [5, 25, 50, 100]                 # percent of new incidents the candidate handles
ANALYSIS = {"min_samples": 5, "decided_floor": 0.90, "max_drop": 0.05}

def arm(alert_id: str, weight: int) -> str:
    """Sticky assignment: an incident goes to the same arm for its whole life."""
    return "canary" if int(hashlib.sha256(alert_id.encode()).hexdigest(), 16) % 100 < weight else "stable"

def analyze(rows: list[dict]) -> tuple[str, str]:
    c = [r for r in rows if r["arm"] == "canary"]
    s = [r for r in rows if r["arm"] == "stable"]
    if len(c) < ANALYSIS["min_samples"]:
        return "wait", f"{len(c)} canary incidents, need {ANALYSIS['min_samples']}"
    rate_c = sum(r["decided"] for r in c) / len(c)
    rate_s = sum(r["decided"] for r in s) / max(len(s), 1)
    if rate_c < ANALYSIS["decided_floor"] or rate_s - rate_c > ANALYSIS["max_drop"]:
        return "fail", f"decided {rate_c:.2f} on canary vs {rate_s:.2f} on stable"
    return "pass", f"decided {rate_c:.2f} on canary vs {rate_s:.2f} on stable"

DECISIONS = PromCounter("aegis_decisions", "Alerts by release, canary arm, and whether the agents decided",
                        ["release", "arm", "outcome"], registry=registry)

def canary(candidate: Deployment, days: list[list[Alert]]) -> dict:
    rows, log = [], []
    for weight, alerts in zip(CANARY_STEPS, days):
        for a in alerts:
            which = arm(a.alert_id, weight)
            serving = candidate if which == "canary" else DEPLOYMENTS["r12.1"]
            d = decide(serving, a)
            DECISIONS.labels(serving.release.release_id, which, "decided" if d["decided"] else "to_a_person").inc()
            rows.append({**d, "arm": which, "weight": weight})
        verdict, why = analyze(rows)                   # cumulative, so a small step still counts
        log.append({"weight": weight, "verdict": verdict, "why": why,
                    "canary": sum(r["arm"] == "canary" and r["weight"] == weight for r in rows)})
        if verdict == "fail":
            return {"release": candidate.release.release_id, "result": "ROLLED BACK", "at": weight,
                    "steps": log, "rows": rows}
    return {"release": candidate.release.release_id, "result": "PROMOTED", "at": 100, "steps": log, "rows": rows}

week = [traffic("TUE", 40), traffic("WED", 40, burst=0.5), traffic("THU", 40), traffic("FRI", 40)]
first = canary(DEPLOYMENTS["r12.2"], week)
for s in first["steps"]:
    print(f"   {s['weight']:3}%  {s['canary']:2} on canary  {s['verdict']:4}  {s['why']}")
print(first["release"], first["result"], "at", f"{first['at']}%")

inv_111 = load_instructions("instructions/investigation-1.1.1.md")
APPROVED_INSTRUCTIONS["investigation@1.1.1"] = inv_111.sha256

class CappedTimelineModel(type(LARGE)):
    """investigation@1.1.1: the first and last failure and a count, never every one."""
    def investigate(self, context, obs):
        result = super().investigate(context, obs)
        n = context["alert"]["failed_attempts"]
        return {**result, "reason": result["reason"] + f" Timeline: {n} failed sign-ins, first to last."}

R12_4 = R12_2.model_copy(update={"release_id": "r12.4", "code": "ghcr.io/gstripling00/aegis:12.4",
    "instructions": {**{k: v for k, v in R12_2.instructions.items() if not k.startswith("investigation@")},
                     "investigation@1.1.1": inv_111.sha256}})
DEPLOYMENTS["r12.4"] = Deployment(R12_4, CappedTimelineModel())
pipeline_runs["r12.4"] = run_pipeline(DEPLOYMENTS["r12.4"], {"agent-owner", "soc-lead"})
shadow_r12_4 = shadow(DEPLOYMENTS["r12.4"], monday)
print("r12.4:", ", ".join(f"{stage} {'pass' if ok else 'FAIL'}" for stage, ok, _ in pipeline_runs["r12.4"]),
      f"| shadow {shadow_r12_4['agree']}/{shadow_r12_4['alerts']}")
second = canary(DEPLOYMENTS["r12.4"], [traffic(d, 40, burst=0.5, seed=1) for d in ("MON2", "TUE2", "WED2", "THU2")])
print(second["release"], second["result"], [f"{s['weight']}% {s['verdict']}" for s in second["steps"]])

# --- Step 12.6: durable, encrypted checkpoints and a run registry (Listing 12.6) ---
from langgraph.checkpoint.serde.encrypted import EncryptedSerializer
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

# In production the key comes from a key management service and never sits in code or a notebook.
CHECKPOINT_KEY = hashlib.sha256(os.environ.get("AEGIS_CHECKPOINT_KEY", "lab-only key").encode()).digest()
serde = EncryptedSerializer.from_pycryptodome_aes(
    JsonPlusSerializer(allowed_msgpack_modules=None),       # strict: plain data only, no arbitrary objects
    key=CHECKPOINT_KEY)
RUN_DB = Path("aegis_ch12_runs.db")
RUN_DB.unlink(missing_ok=True)
run_store = sqlite3.connect(RUN_DB, check_same_thread=False)
secure_saver = SqliteSaver(run_store, serde=serde)
run_store.execute("""CREATE TABLE runs (thread_id TEXT PRIMARY KEY, incident_id TEXT, release TEXT,
                     schema INTEGER, status TEXT, started_at TEXT, closed_at TEXT)""")

class TeamState12(TeamState):
    release: str                         # the release that started this run, checkpointed with it

def on_release(step):
    """Run a node inside the deployment that started the run, and stamp its events."""
    def node(state: TeamState12) -> dict:
        with DEPLOYMENTS[state["release"]].active():
            out = step(state)
        return {**out, "events": [{**e, "release": state["release"]} for e in out.get("events", [])]}
    return node

team12 = StateGraph(TeamState12)
for name, fn in [("triage", triage_step), ("investigation", investigation_step), ("scope", scope_step),
                 ("remediation", acting_as("aegis-remediation", remediation_step)), ("approval", approval_step),
                 ("execute", acting_as("aegis-executor", execute_step)),
                 ("reporting", acting_as("aegis-reporting", reporting_step))]:
    team12.add_node(name, on_release(fn))
team12.add_edge(START, "triage")
team12.add_conditional_edges("triage", after_triage, ["investigation", END])
team12.add_conditional_edges("investigation", after_investigation, ["scope", END])
team12.add_edge("scope", "remediation")
team12.add_conditional_edges("remediation", after_remediation, ["approval", END])
team12.add_conditional_edges("approval", after_approval, ["approval", "remediation", "execute"])
team12.add_edge("execute", "reporting")
team12.add_edge("reporting", END)
team12_graph = team12.compile(checkpointer=secure_saver)

LAB_NOW = datetime(2026, 12, 7, 9, 0, tzinfo=timezone.utc)   # the lab's clock, so every run reads the same

def cfg(thread_id):
    return {"configurable": {"thread_id": thread_id}}

def record_run(thread_id, out, at):
    status = "paused" if "__interrupt__" in out else "done"
    run_store.execute("UPDATE runs SET status = ?, closed_at = ? WHERE thread_id = ?",
                      (status, None if status == "paused" else at.isoformat(), thread_id))
    run_store.commit()
    return status

def start(alert: Alert, release: str, at=LAB_NOW) -> str:
    thread_id = f"team12-{alert.alert_id}"
    forget(alert.alert_id)
    run_store.execute("INSERT INTO runs VALUES (?, ?, ?, ?, 'running', ?, NULL)",
                      (thread_id, alert.alert_id, release, DEPLOYMENTS[release].release.state_schema, at.isoformat()))
    out = team12_graph.invoke({**new_team_run(alert), "release": release}, cfg(thread_id))
    return record_run(thread_id, out, at)

ALT = lambda n, **kw: Alert(**{"alert_id": f"ALT-{n}", "user_id": "userid123", "source_ip": "198.51.100.4",
                               "failed_attempts": 12, "successful_attempts": 1, "device_known": False, **kw})
benign = lambda n: Alert(**{**TEMPLATES[0].input, "alert_id": f"ALT-{n}"})
print("ALT-1820:", start(ALT(1820), "r12.1"))
raw = b"".join(row[0] for row in run_store.execute("SELECT checkpoint FROM checkpoints"))
plain = b"".join(row[0] for row in graph_db.execute("SELECT checkpoint FROM checkpoints WHERE thread_id = 'team-ALT-1801'"))
print("userid123 readable in a Chapter 9 checkpoint:", b"userid123" in plain, "| in a Chapter 12 checkpoint:", b"userid123" in raw)
print("resumable with the key:", team12_graph.get_state(cfg("team12-ALT-1820")).values["alert"]["user_id"])

# --- Step 12.7: retention, a schedule per kind of record (Listing 12.7) ---
RETENTION = {   # kind -> days kept after the incident closes; privacy and legal approve this table
    "checkpoints": 30, "incident_records": 365, "reports": 365, "label_queue": 90, "audit_chain": 7 * 365}

def purge(now=LAB_NOW) -> dict:
    """Delete what has outlived its schedule. Checkpoints go first: they hold the most raw evidence."""
    cutoff = (now - timedelta(days=RETENTION["checkpoints"])).isoformat()
    old = [t for (t,) in run_store.execute(
        "SELECT thread_id FROM runs WHERE status = 'done' AND closed_at < ?", (cutoff,))]
    for thread_id in old:
        secure_saver.delete_thread(thread_id)                  # every checkpoint and pending write
        run_store.execute("UPDATE runs SET status = 'purged' WHERE thread_id = ?", (thread_id,))
    run_store.commit()
    return {"purged": old, "kept_paused": [t for (t,) in run_store.execute(
        "SELECT thread_id FROM runs WHERE status = 'paused'")]}

for n, days_ago in ((1811, 45), (1813, 40), (1819, 10)):
    start(benign(n), "r12.1", at=LAB_NOW - timedelta(days=days_ago))
count = lambda: run_store.execute("SELECT COUNT(DISTINCT thread_id) FROM checkpoints").fetchone()[0]
before = count()
purged = purge()
print(f"threads with checkpoints: {before} -> {count()}")
print("purged:", purged["purged"], "| kept, still paused:", purged["kept_paused"])
print("kept by schedule:", {k: f"{v} days" for k, v in RETENTION.items() if k != "checkpoints"})

# --- Step 12.8: runs that span a deploy finish on the release that started them (Listing 12.8) ---
ROUTER = {"stable": "r12.1", "draining": set()}

def promote(release_id: str):
    """New incidents start on the new release; the old one drains instead of stopping."""
    ROUTER["draining"].add(ROUTER["stable"])
    ROUTER["stable"] = release_id

def resume(thread_id: str, reply: dict, serving: str = None, at=LAB_NOW) -> str:
    release, schema = run_store.execute("SELECT release, schema FROM runs WHERE thread_id = ?",
                                        (thread_id,)).fetchone()
    serving = serving or release
    if DEPLOYMENTS[serving].release.state_schema != schema:
        raise ConfigError(f"{thread_id} was checkpointed with state schema {schema}; {serving} reads "
                          f"schema {DEPLOYMENTS[serving].release.state_schema}. Finish it on {release} or migrate it.")
    if serving != release:
        raise ConfigError(f"{thread_id} started on {release}; it resumes there, not on {serving}")
    out = team12_graph.invoke(Command(resume=reply), cfg(thread_id))
    status = record_run(thread_id, out, at)
    paused = run_store.execute("SELECT COUNT(*) FROM runs WHERE release = ? AND status = 'paused'",
                               (release,)).fetchone()[0]
    if release in ROUTER["draining"] and not paused:
        ROUTER["draining"].discard(release)                    # its last run finished: retire it
    return status

def approve(thread_id: str) -> dict:
    plan = team12_graph.get_state(cfg(thread_id)).values["plan"]
    return {"token": sign_in_and_approve("analyst07", plan)}

promote("r12.4")
print("after the deploy:", {"stable": ROUTER["stable"], "draining": sorted(ROUTER["draining"])})
print("ALT-1821:", start(ALT(1821, failed_attempts=90), ROUTER["stable"]))
print("ALT-1820 resumes:", resume("team12-ALT-1820", approve("team12-ALT-1820")),
      "| draining now:", sorted(ROUTER["draining"]) or "none")
releases_seen = Counter(e["release"] for e in team12_graph.get_state(cfg("team12-ALT-1820")).values["events"])
print("ALT-1820 ran on:", dict(releases_seen))

R13_0 = R12_4.model_copy(update={"release_id": "r13.0", "state_schema": 2, "code": "ghcr.io/gstripling00/aegis:13.0"})
DEPLOYMENTS["r13.0"] = Deployment(R13_0, CappedTimelineModel())
try:
    resume("team12-ALT-1821", approve("team12-ALT-1821"), serving="r13.0")
except ConfigError as err:
    print("refused:", err)
print("ALT-1821 resumes on r12.4:", resume("team12-ALT-1821", approve("team12-ALT-1821")))

# A rolled-back release's paused runs aren't trusted to finish: each incident starts again on stable
print("ALT-1825 on the r12.2 canary:", start(ALT(1825, failed_attempts=14), "r12.2"))

def drain_rolled_back(release_id: str) -> list[str]:
    restarted = []
    for thread_id, incident_id in run_store.execute(
            "SELECT thread_id, incident_id FROM runs WHERE release = ? AND status = 'paused'", (release_id,)).fetchall():
        run_store.execute("UPDATE runs SET status = 'superseded' WHERE thread_id = ?", (thread_id,))
        values = team12_graph.get_state(cfg(thread_id)).values
        again = Alert(**{**values["alert"], "alert_id": incident_id + "-R"})
        restarted.append(f"{incident_id} -> {again.alert_id} on {ROUTER['stable']}: {start(again, ROUTER['stable'])}")
    run_store.commit()
    return restarted


print("drained:", drain_rolled_back("r12.2"))

# --- Step 12.9: service-level objectives and error budgets (Listing 12.9) ---
class SLO(Contract):
    name: str
    good: str                          # what counts as a good event
    target: float
    owner: str

SLOS = [
    SLO(name="answered", good="the alert reaches a decision or a person within 5 minutes", target=0.995,
        owner="platform-engineering"),
    SLO(name="decided", good="the agents decide the alert without handing it to a person", target=0.90,
        owner="soc-lead"),
    SLO(name="reports_first_try", good="a report passes check_report() on its first draft", target=0.80,
        owner="agent-engineering"),
]
QUALITY_FLOORS = {"attack_recall": 1.0}     # a floor is never budgeted: one miss blocks the next release

def simulated_month(seed=12) -> list[dict]:
    """30 days in 5-minute buckets: ordinary noise, a 25-minute model-server outage, and the r12.2 canary."""
    rng, buckets, start_at = random.Random(seed), [], LAB_NOW - timedelta(days=30)
    for i in range(30 * 288):
        at = start_at + timedelta(minutes=5 * i)
        n = rng.choice((1, 2, 2, 3))
        b = {"at": at, "events": n, "answered_bad": 0,
             "decided_bad": sum(rng.random() < 0.045 for _ in range(n)),
             "reports": 1 if rng.random() < 0.3 else 0}
        b["report_bad"] = int(b["reports"] and rng.random() < 0.12)
        if at.date().isoformat() == "2026-11-19" and 9 * 60 + 40 <= at.hour * 60 + at.minute < 10 * 60 + 5:
            b["answered_bad"] = n                                  # model server down: every alert waits
        if at.date().isoformat() == "2026-12-02" and 14 <= at.hour < 16:
            b["decided_bad"] += rng.random() < 0.07                     # the r12.2 canary at 25%
        buckets.append(b)
    return buckets

def budget(buckets, slo: SLO) -> dict:
    total = sum(b["reports"] if slo.name == "reports_first_try" else b["events"] for b in buckets)
    bad = sum(b[{"answered": "answered_bad", "decided": "decided_bad", "reports_first_try": "report_bad"}[slo.name]]
              for b in buckets)
    allowed = (1 - slo.target) * total
    return {"measured": 1 - bad / total, "used": bad / allowed if allowed else 0.0, "bad": bad, "total": total}

def burn_alerts(buckets, slo: SLO, rules=((12, 1, 14.4, "page"), (72, 6, 6.0, "ticket"))) -> list[str]:
    """Multiwindow burn-rate alerts: a long window to be sure, a short one to know it's still happening."""
    key = {"answered": "answered_bad", "decided": "decided_bad"}[slo.name]
    fired = []
    for long_n, short_n, rate, severity in rules:          # windows counted in 5-minute buckets
        for i in range(long_n, len(buckets)):
            def burn(n):
                w = buckets[i - n:i]
                return (sum(b[key] for b in w) / max(sum(b["events"] for b in w), 1)) / (1 - slo.target)
            if burn(long_n) > rate and burn(short_n) > rate:
                at = buckets[i - 1]["at"]
                fired.append(f"{at:%b %d %H:%M} {severity:6} {slo.name} burning {burn(long_n):.0f}x over "
                             f"{long_n * 5 // 60}h")
                break                                       # the first firing; the rest are the same alert
    return fired

month = simulated_month()
for slo in SLOS:
    b = budget(month, slo)
    print(f"  {slo.name:17} target {slo.target:.3f}  measured {b['measured']:.4f}  budget used {b['used']:4.0%}"
          f"  {'ok' if b['used'] < 1 else 'EXHAUSTED'}  ({slo.owner})")
for slo in SLOS[:2]:
    for line in burn_alerts(month, slo):
        print("  alert:", line)
print("  quality floor attack_recall:", QUALITY_FLOORS["attack_recall"], "on every release's golden set (Chapter 11's gate)")

# --- Step 12.10: what an incident costs (Listing 12.10) ---
PRICES = {   # USD per GPU-hour, Google Cloud on-demand list prices checked December 5, 2026. Replace with yours.
    "nvidia-l4": {"usd_per_hour": 0.7068, "source": "g2-standard-4, 1 L4"},
    "nvidia-h100-80gb": {"usd_per_hour": 11.06, "source": "a3-highgpu-8g, per GPU"},
}
SERVING = {  # where each open-weight model runs, and its throughput under your load (lab values: assumed)
    "google/gemma-4-E4B-it": {"gpu": "nvidia-l4", "tokens_per_second": 1800},
    "google/gemma-4-31B-it": {"gpu": "nvidia-h100-80gb", "tokens_per_second": 2400},
}

def usd_per_million(model_id: str) -> float:
    s = SERVING[model_id]
    return PRICES[s["gpu"]]["usd_per_hour"] / 3600 / s["tokens_per_second"] * 1_000_000

class BudgetExceeded(ValueError):
    pass

LEDGER = []                                   # one row per model call: agent, model, tokens

class Metered:
    """Counts tokens on every call. The lab estimates 4 characters per token; vLLM returns exact usage."""
    budget = None                             # tokens per incident; None means no cap
    def __init__(self, inner, model_id: str, agent: str = None):
        self.inner, self.model_id, self.agent = inner, model_id, agent
    def __call__(self, instructions, context):
        reply = self.inner(instructions, context)
        tokens = (len(instructions) + len(json.dumps(context)) + len(json.dumps(reply))) // 4
        LEDGER.append({"agent": self.agent or context.get("agent", "?"), "model": self.model_id, "tokens": tokens})
        if Metered.budget and sum(r["tokens"] for r in LEDGER) > Metered.budget:
            raise BudgetExceeded(f"incident used {sum(r['tokens'] for r in LEDGER)} tokens, budget {Metered.budget}")
        return reply
    def __getattr__(self, name):
        return getattr(self.inner, name)

def cost(rows) -> dict:
    by_agent = {}
    for r in rows:
        a = by_agent.setdefault(r["agent"], {"tokens": 0, "usd": 0.0})
        a["tokens"] += r["tokens"]
        a["usd"] += r["tokens"] * usd_per_million(r["model"]) / 1_000_000
    return by_agent

@contextmanager
def metered(release: Release, investigation_model):
    """Wrap every agent's model with a meter, priced by the model the release names for it."""
    global local_model, REMEDIATION_MODEL, REPORTING_MODEL
    saved = local_model, REMEDIATION_MODEL, REPORTING_MODEL
    by_agent = lambda inner: lambda i, c: Metered(inner, release.models[c["agent"]])(i, c)
    local_model = by_agent(investigation_model)             # Triage and Investigation share this seam
    REMEDIATION_MODEL = Metered(saved[1], release.models["remediation"], "remediation")
    REPORTING_MODEL = Metered(saved[2], release.models["reporting"], "reporting")
    try:
        yield
    finally:
        local_model, REMEDIATION_MODEL, REPORTING_MODEL = saved

def team_cost(alert: Alert, release: Release, model) -> dict:
    LEDGER.clear()
    thread = f"cost-{alert.alert_id}"
    forget(alert.alert_id)
    with metered(release, model):
        out = team_graph.invoke(new_team_run(alert), cfg(thread))
        if "__interrupt__" in out:
            plan = out["__interrupt__"][0].value["plan"]
            team_graph.invoke(Command(resume={"token": sign_in_and_approve("analyst07", plan)}), cfg(thread))
    return cost(LEDGER)

for m in SERVING:
    print(f"  {m:15} on {SERVING[m]['gpu']:17} ${usd_per_million(m):.3f} per million tokens")
per_agent = team_cost(ALT(1840), R12_4, CappedTimelineModel())
total = sum(a["usd"] for a in per_agent.values())
for agent, a in per_agent.items():
    print(f"  {agent:14} {a['tokens']:6} tokens  ${a['usd']:.5f}")
print(f"  one contained incident: ${total:.4f} | per 1,000: ${total * 1000:.2f}")

Metered.budget = 8000                         # tokens per incident: a runaway loop stops here, not on the bill
LEDGER.clear()
forget("ALT-1841")
with metered(R12_4, CappedTimelineModel()):
    capped = system_decision(ALT(1841))
Metered.budget = None
print("with an 8,000-token budget:", capped["status"], "after", sum(r["tokens"] for r in LEDGER), "tokens")

# --- Step 12.11: a routing policy picks the model for each call (Listing 12.11) ---
def reputation(context) -> str:
    ip = next((o for o in context["observations"] if o["tool"] == "ip_lookup"), None)
    records = ip["content"]["records"] if ip else []
    return records[0]["reputation"] if records else "UNKNOWN"

M31B = lambda i, c: Metered(LARGE, "google/gemma-4-31B-it")(i, c)
ME4B = lambda i, c: Metered(SMALL, "google/gemma-4-E4B-it")(i, c)

class AllLarge:                       # r12.1's policy: Investigation always on the 31B model
    def __call__(self, i, c):
        return (M31B if c["agent"] == "investigation" else ME4B)(i, c)

class AllSmall:                       # Chapter 11's cheaper candidate
    def __call__(self, i, c):
        return ME4B(i, c)

class FixedCutoff:                    # decided before any model call, from what Triage already found
    RISKY = {"MALICIOUS", "SUSPICIOUS", "UNKNOWN"}
    def __call__(self, i, c):
        return (M31B if c["agent"] == "investigation" and reputation(c) in self.RISKY else ME4B)(i, c)

class Cascade:                        # the small model first; code decides whether its answer is enough
    def __call__(self, i, c):
        reply = ME4B(i, c)
        closing = reply.get("action") == "FINAL" and (reply.get("decision") or {}).get("status") == "CLOSE"
        if c["agent"] == "investigation" and closing and reputation(c) != "TRUSTED":
            return M31B(i, c)         # closing is the costly mistake, so a risky close goes up a size
        return reply

logging.getLogger("dspy").setLevel(logging.WARNING)

def evaluate(policy, tag: str) -> dict:
    LEDGER.clear()
    s = scores(run_golden(policy, tag=tag))
    usd = sum(a["usd"] for a in cost(LEDGER).values()) / len(TEMPLATES)
    share = sum(r["tokens"] for r in LEDGER if r["model"] == "google/gemma-4-31B-it") / sum(r["tokens"] for r in LEDGER)
    ok, _ = release_gate({**shared, "attack_recall": s["attack_recall"], "benign_precision": s["benign_precision"]})
    dspy_score = dspy.Evaluate(devset=devset, metric=attack_safe, num_threads=1,
                               display_progress=False)(AegisTriage(policy, f"dspy-{tag}")).score
    return {"attack_recall": s["attack_recall"], "benign_precision": s["benign_precision"],
            "usd_per_1000": usd * 1000, "share_31b": share, "dspy": dspy_score, "gate": ok}

POLICIES = {"all-31b": AllLarge(), "all-e4b": AllSmall(), "fixed-cutoff": FixedCutoff(), "cascade": Cascade()}
results = {name: evaluate(p, name.replace("-", "")) for name, p in POLICIES.items()}
print(f"  {'policy':13} recall  precision  $/1,000  on 31B  dspy   gate   (Investigation's calls)")
for name, r in results.items():
    print(f"  {name:13} {r['attack_recall']:6.2f}  {r['benign_precision']:9.2f}  {r['usd_per_1000']:7.2f}"
          f"  {r['share_31b']:6.0%}  {r['dspy']:5.1f}  {'RELEASE' if r['gate'] else 'BLOCKED'}")
chosen = min((n for n, r in results.items() if r["gate"]), key=lambda n: results[n]["usd_per_1000"])
print("chosen:", chosen, "| the cheapest policy that passes the gate")

# --- Step 12.12: package it the way production runs it (Listing 12.12) ---
DEPLOY = Path("deploy")
(DEPLOY / "k8s").mkdir(parents=True, exist_ok=True)
release = R12_4
(DEPLOY / "release.json").write_text(json.dumps({**release.model_dump(), "digest": release.digest()}, indent=1))
(DEPLOY / "Dockerfile").write_text(f"""FROM python:3.12-slim-bookworm
RUN useradd --uid 10001 --create-home aegis
WORKDIR /app
COPY requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY --chown=aegis:aegis aegis/ ./aegis/
COPY --chown=aegis:aegis release.json config/ ./
LABEL org.aegis.release="{release.release_id}" org.aegis.digest="{release.digest()}"
ENV LANGGRAPH_STRICT_MSGPACK=true
USER aegis
HEALTHCHECK CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready')"
CMD ["uvicorn", "aegis.api:app", "--host", "0.0.0.0", "--port", "8000"]
""")
COMPOSE = {
    "services": {
        "aegis-api": {"build": ".", "image": release.code, "ports": ["8000:8000"],
                      "environment": {"AEGIS_DB_URL_FILE": "/run/secrets/db_url",
                                      "AEGIS_CHECKPOINT_KEY_FILE": "/run/secrets/checkpoint_key",
                                      "OTEL_EXPORTER_OTLP_ENDPOINT": "http://jaeger:4318",
                                      "AEGIS_MODEL_URLS": "e4b=http://vllm-e4b:8000/v1,31b=http://vllm-31b:8000/v1"},
                      "secrets": ["db_url", "checkpoint_key"],
                      "healthcheck": {"test": ["CMD", "python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/ready')"],
                                      "interval": "15s"},
                      "depends_on": {"postgres": {"condition": "service_healthy"}, "opa": {"condition": "service_started"}}},
        "postgres": {"image": "postgres:18.7", "environment": {"POSTGRES_PASSWORD_FILE": "/run/secrets/db_password"},
                     "secrets": ["db_password"], "volumes": ["pgdata:/var/lib/postgresql"],
                     "healthcheck": {"test": ["CMD", "pg_isready"], "interval": "10s"}},
        "opa": {"image": "openpolicyagent/opa:1.23.0-static", "command": ["run", "--server", "/policies"],
                "volumes": ["./config/policies:/policies:ro"]},
        "vllm-31b": {"image": "vllm/vllm-openai:v0.34.0", "command": ["google/gemma-4-31B-it", "--max-model-len", "32768"],
                     "deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"], "count": 1}]}}}},
        "vllm-e4b": {"image": "vllm/vllm-openai:v0.34.0", "command": ["google/gemma-4-E4B-it", "--max-model-len", "32768"],
                     "deploy": {"resources": {"reservations": {"devices": [{"capabilities": ["gpu"], "count": 1}]}}}},
        "jaeger": {"image": "cr.jaegertracing.io/jaegertracing/jaeger:2.23.0"},
        "prometheus": {"image": "prom/prometheus:v3.13.5", "volumes": ["./prometheus:/etc/prometheus:ro"]},
    },
    "secrets": {name: {"file": f"./secrets/{name}"} for name in ("db_url", "db_password", "checkpoint_key")},
    "volumes": {"pgdata": {}},
}
(DEPLOY / "compose.yaml").write_text(yaml.safe_dump(COMPOSE, sort_keys=False))
ROLLOUT = [
    {"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout", "metadata": {"name": "aegis-api"},
     "spec": {"selector": {"matchLabels": {"app": "aegis-api"}}, "strategy": {"canary": {"steps": [step for w in CANARY_STEPS[:-1] for step in
                                                ({"setWeight": w}, {"analysis": {"templates": [{"templateName": "aegis-decided"}]}})]}},
              "template": {"metadata": {"labels": {"app": "aegis-api", "aegis/release": release.release_id}},
                           "spec": {"containers": [{"name": "aegis-api", "image": release.code}]}}}},
    {"apiVersion": "argoproj.io/v1alpha1", "kind": "AnalysisTemplate", "metadata": {"name": "aegis-decided"},
     "spec": {"metrics": [{"name": "decided", "interval": "10m", "count": 3, "failureLimit": 1,
                           "successCondition": f"result[0] >= {ANALYSIS['decided_floor']}",
                           "provider": {"prometheus": {"address": "http://prometheus:9090", "query":
                               'sum(rate(aegis_decisions_total{arm="canary",outcome="decided"}[10m])) / '
                               'sum(rate(aegis_decisions_total{arm="canary"}[10m]))'}}}]}},
]
(DEPLOY / "k8s" / "rollout.yaml").write_text(yaml.safe_dump_all(ROLLOUT, sort_keys=False))

def check_deploy(folder: Path) -> list[tuple[str, bool]]:
    compose = yaml.safe_load((folder / "compose.yaml").read_text())
    rollout = list(yaml.safe_load_all((folder / "k8s" / "rollout.yaml").read_text()))
    docker = (folder / "Dockerfile").read_text()
    images = [s["image"] for s in compose["services"].values()]
    env = {k: v for s in compose["services"].values() for k, v in (s.get("environment") or {}).items()}
    weights = [s["setWeight"] for s in rollout[0]["spec"]["strategy"]["canary"]["steps"] if "setWeight" in s]
    return [
        ("every image pinned to a version", all(":" in i and not i.endswith(":latest") for i in images)),
        ("secrets come from files, never values", all(k.endswith("_FILE") for k in env if re.search("PASSWORD|KEY|SECRET|DB_URL", k))),
        ("the API has a health check", "healthcheck" in compose["services"]["aegis-api"]),
        ("the image runs as a non-root user", "USER aegis" in docker),
        ("strict checkpoint deserialization", "LANGGRAPH_STRICT_MSGPACK=true" in docker),
        ("image label matches the manifest", release.digest() in docker),
        ("rollout steps match the canary plan", weights == CANARY_STEPS[:-1]),
        ("analysis floor matches the canary plan", str(ANALYSIS["decided_floor"]) in json.dumps(rollout[1])),
    ]

for name, ok in check_deploy(DEPLOY):
    print(f"  {'pass' if ok else 'FAIL'}  {name}")
print("  services:", ", ".join(COMPOSE["services"]))

# --- Step 12.8b: a shared-link approval survives a restart (Listing 12.8b) ---
# Chapter 8 kept its checkpoints in memory, so a restart lost a paused approval. In production the same graph
# checkpoints to the encrypted store, and the analyst's signed approval (Chapter 10) resumes it after a restart.
LINK_RUN = {"configurable": {"thread_id": "link-A41"}, "recursion_limit": 20}
link_durable = shared_link.g.compile(checkpointer=secure_saver)
paused = link_durable.invoke({"event": shared_link.alert.copy(), "mode": "normal"}, LINK_RUN)
print("paused for the analyst:", paused["__interrupt__"][0].value["action"], paused["__interrupt__"][0].value["target"])

restarted = shared_link.g.compile(checkpointer=SqliteSaver(    # the service restarts: new connection, same key
    sqlite3.connect(RUN_DB, check_same_thread=False), serde=serde))
proposal = restarted.get_state(LINK_RUN).tasks[0].interrupts[0].value
approval = tokens.issue("analyst07", "aegis-approval", "link:approve", ttl=600, plan=link_digest(proposal))
claims = tokens.verify(approval, "aegis-approval", "link:approve")
assert claims["plan"] == link_digest(proposal)                 # signed for this proposal, not another
link_done = restarted.invoke(Command(resume="approve"), LINK_RUN)
print("after the restart:", link_done["report"], "| approved by", claims["sub"])
link_raw = b"".join(r[0] for r in run_store.execute("SELECT checkpoint FROM checkpoints WHERE thread_id = 'link-A41'"))
print("disable_link readable in its checkpoint:", b"disable_link" in link_raw)

# --- Check your work ---
def test_manifest_pins_behavior():
    assert STABLE.digest() != R12_2.digest() and changed(STABLE, R12_2)["instructions"]
    assert STABLE.digest() == STABLE.model_copy(update={"release_id": "renamed"}).digest()

def test_golden_changes_ship_alone():
    assert plan_release(STABLE, golden_and_prompt).refused

def test_pipeline_blocks_the_cheaper_model():
    assert pipeline_runs["r12.3"][-1][:2] == ("gate", False) and all(ok for _, ok, _ in pipeline_runs["r12.2"])

def test_canary_rolls_back_and_promotes():
    assert first["result"] == "ROLLED BACK" and first["at"] == 25 and second["result"] == "PROMOTED"

def test_checkpoints_are_encrypted():
    assert b"userid123" not in b"".join(r[0] for r in run_store.execute("SELECT checkpoint FROM checkpoints"))

def test_retention_purges_only_closed_runs():
    assert purged["purged"] == ["team12-ALT-1811", "team12-ALT-1813"] and "team12-ALT-1820" in purged["kept_paused"]

def test_paused_runs_finish_where_they_started():
    assert set(releases_seen) == {"r12.1"} and not ROUTER["draining"]

def test_cascade_is_cheapest_that_passes():
    assert chosen == "cascade" and results["cascade"]["usd_per_1000"] < results["all-31b"]["usd_per_1000"]
    assert not results["all-e4b"]["gate"]

def test_routing_change_is_blocked_by_the_gate():
    stage, ok, note = pipeline_runs["r12.3r"][-1]
    assert (stage, ok) == ("gate", False) and "routing_misroutes" in note

def test_link_approval_survives_a_restart():
    assert link_done["report"] == "A41 | COMPLETE | VERIFIED" and link_raw and b"disable_link" not in link_raw

def test_deploy_files_pass_their_checks():
    assert all(ok for _, ok in check_deploy(DEPLOY))

for test in [test_manifest_pins_behavior, test_golden_changes_ship_alone, test_pipeline_blocks_the_cheaper_model,
             test_canary_rolls_back_and_promotes, test_checkpoints_are_encrypted,
             test_retention_purges_only_closed_runs, test_paused_runs_finish_where_they_started,
             test_cascade_is_cheapest_that_passes, test_routing_change_is_blocked_by_the_gate,
             test_link_approval_survives_a_restart, test_deploy_files_pass_their_checks]:
    test()
    print("PASS", test.__name__)
