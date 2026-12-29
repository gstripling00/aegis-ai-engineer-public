# %% [markdown]
# # Chapter 8: The Shared Link
# Every agent and external service in this notebook is a test double: a Python function that returns
# predictable results. LangGraph performs the actual scheduling, parallel execution, state consolidation,
# checkpointing, and interruption of the workflow.

# %% install
# %pip install -q langgraph==1.3.6

# %% step 8.1
# ---------------- Step 8.1: Define One Alert and Three Assignments ----------------
from typing import TypedDict, Annotated
from uuid import uuid4
from copy import deepcopy
from langgraph.graph import StateGraph, START, END
from langgraph.types import Send, Command, interrupt
from langgraph.checkpoint.memory import InMemorySaver

alert = dict(case="A41", file="F8", link="L2", rev=7)

sources = {
    "T1": ("catalog", "E11", "restricted"),
    "T2": ("sharing", "E12", "public"),
    "T3": ("exceptions", "E13", "none")
}

def triage(event):
    if event != alert:
        raise ValueError("Unexpected case in this single-case lab")
    return {k: row[0] for k, row in sources.items()}

def merge(left, right):
    out = dict(left)
    for key, value in right.items():
        if key in out and out[key] != value:
            raise ValueError(f"Conflicting result for {key}")
        out[key] = value
    return out

class Case(TypedDict, total=False):
    event: dict
    expected: dict
    results: Annotated[dict, merge]
    mode: str
    coverage: str
    gaps: list
    proposal: dict
    decision: str
    outcome: str
    report: str

def distribute(s):
    return [Send("worker", dict(task=k, source=v, event=s["event"],
                                mode=s["mode"]))
            for k, v in s["expected"].items()]

def read_for_task(task, source, event, mode):
    if event != alert or sources[task][0] != source:
        raise PermissionError("Outside assignment")
    if task == "T3" and mode == "offline":
        raise TimeoutError
    _, evidence, value = sources[task]
    return {"id": evidence, "value": value}

print(triage(alert))

# %% step 8.2
# ---------------- Step 8.2: Coordinate the Work ----------------
def join(s):
    expected, actual = set(s["expected"]), set(s["results"])
    gaps = expected ^ actual
    for key in expected & actual:
        r = s["results"][key]
        if r.get("status") != "OK" or r.get("id") != sources[key][1]:
            gaps.add(key)
    return {"gaps": sorted(gaps),
            "coverage": "COMPLETE" if expected and not gaps else "PARTIAL"}

def supervisor(s):
    if s["coverage"] != "COMPLETE":
        return "refer"
    facts = tuple(s["results"][k]["value"] for k in ("T1","T2","T3"))
    return "propose" if facts == ("restricted","public","none") else "refer"

def remediation(target, ids):
    return dict(action="disable_link", target=target, basis=ids)

def review(s):
    choice = interrupt(deepcopy(s["proposal"]))
    if choice not in ("approve","decline"):
        raise ValueError("Unknown decision")
    return {"decision": choice}

def conditional_update(plan, live):
    if plan["target"] != live["target"]:
        return "STALE"
    live["public"] = False
    return "VERIFIED" if live["public"] is False else "UNKNOWN"

def investigation(task, source, event, mode):
    # Test double for Investigation: reads its assigned source, with injected faults.
    if mode == "missing" and task == "T3":
        return None
    finding = read_for_task(task, source, event, mode)
    if mode == "wrong" and task == "T2":
        finding = dict(finding, id="E99")
    return finding

def assign(s):
    return {"expected": triage(s["event"])}

def worker(a):
    try:
        finding = investigation(a["task"], a["source"], a["event"], a["mode"])
    except TimeoutError:
        return {"results": {a["task"]: {"status": "UNAVAILABLE"}}}
    if finding is None:
        return {}
    return {"results": {a["task"]: dict(finding, status="OK")}}

def refer(s):
    return {"outcome": "REVIEW_REQUIRED"}

def propose(s):
    ids = [s["results"][k]["id"] for k in ("T1","T2","T3")]
    plan = remediation(dict(s["event"]), ids)
    if plan["target"] != s["event"] or plan["basis"] != [sources[k][1] for k in ("T1","T2","T3")]:
        raise ValueError("Proposal does not match the validated evidence")
    return {"proposal": plan}

def live_permission(s):
    # Test double for the document management service.
    rev = 8 if s["mode"] == "changed" else s["event"]["rev"]
    return {"target": dict(s["event"], rev=rev), "public": True}

def execute(s):
    if s["decision"] != "approve":
        return {"outcome": "DECLINED"}
    return {"outcome": conditional_update(s["proposal"], live_permission(s))}

def publish(s):
    # Test double for Reporting, checked against working state before it is accepted.
    report = f'{s["event"]["case"]} | {s["coverage"]} | {s["outcome"]}'
    if s["outcome"] not in report or s["coverage"] not in report:
        raise ValueError("Report does not match working state")
    return {"report": report}

g = StateGraph(Case)
for fn in (assign,worker,join,refer,propose,review,execute,publish):
    g.add_node(fn.__name__, fn)
g.add_edge(START, "assign")
g.add_conditional_edges("assign", distribute)
g.add_edge("worker","join")
g.add_conditional_edges("join", supervisor)
for a,b in [("refer","publish"), ("propose","review"), ("review","execute"),
            ("execute","publish"), ("publish",END)]:
    g.add_edge(a,b)

graph = g.compile(checkpointer=InMemorySaver())

def begin(mode="normal"):
    config = {"configurable":{"thread_id":uuid4().hex},"recursion_limit":20}
    return config, graph.invoke({"event":alert.copy(),"mode":mode}, config)

cfg, pending = begin()
print(pending["coverage"], sorted(pending["results"]))
print(pending["__interrupt__"][0].value)

# %% analyst
# ---------------- Analyst decision ----------------
choice = "approve"
finished = graph.invoke(Command(resume=choice), cfg)
print(finished["report"])

# %% step 8.3
# ---------------- Step 8.3: Test the Team ----------------
tests = [
    ("normal","approve","COMPLETE","VERIFIED",[]),
    ("normal","decline","COMPLETE","DECLINED",[]),
    ("changed","approve","COMPLETE","STALE",[]),
    ("offline","approve","PARTIAL","REVIEW_REQUIRED",["T3"]),
    ("missing","approve","PARTIAL","REVIEW_REQUIRED",["T3"]),
    ("wrong","approve","PARTIAL","REVIEW_REQUIRED",["T2"])
]
for mode, choice, coverage, outcome, gaps in tests:
    cfg, result = begin(mode)
    if "__interrupt__" in result:
        result = graph.invoke(Command(resume=choice), cfg)
    assert result["coverage"] == coverage, (mode, choice)
    assert result["outcome"] == outcome, (mode, choice)
    assert result["gaps"] == gaps, (mode, choice)
    if gaps:
        assert "proposal" not in result
        assert "decision" not in result
    print(f"{mode:8} {choice:8} {result['report']}")
print("All six scenarios passed.")

assert merge({"T1":1},{"T1":1}) == {"T1":1}

try:
    merge({"T1":1},{"T1":2})
except ValueError:
    print("Conflicting replay rejected.")
else:
    raise AssertionError("Conflicting replay accepted")

try:
    read_for_task("T1","sharing",alert,"normal")
except PermissionError:
    print("Out-of-scope read denied.")
else:
    raise AssertionError("Read outside assignment")
