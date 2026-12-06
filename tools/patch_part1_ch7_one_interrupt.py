#!/usr/bin/env python3
"""Chapter 7's ask() calls interrupt() once per run of the node, as LangGraph recommends.

Usage: python3 tools/patch_part1_ch7_one_interrupt.py [notebooks/part1_one_agent.ipynb]

Before: ask() looped `while True` around interrupt() to re-ask after a refused answer. On every
resume LangGraph reruns the node from the top and replays earlier answers by position, so the
loop worked but grew more expensive with each re-ask, and the docs advise against it.
After: ask() calls interrupt() once. A refused answer is stored in state as `rejection`, the
conditional edge routes back to `ask`, and the next run asks again with the reason attached.
Rerun tools/make_chapter_labs.py afterward.
"""
import sys
from pathlib import Path

import nbformat as nbf

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb")
nb = nbf.read(SRC, as_version=4)
start = next(i for i, c in enumerate(nb.cells) if c.source.startswith("# Chapter 7"))
ch7 = nb.cells[start:]


def cell(prefix):
    found = [c for c in ch7 if c.source.startswith(prefix)]
    assert len(found) == 1, f"{prefix!r}: {len(found)} cells"
    return found[0]


def swap(c, old, new):
    assert c.source.count(old) == 1, f"{old[:50]!r} found {c.source.count(old)} times"
    c.source = c.source.replace(old, new)


state_cell = cell("# --- Step 7.4")
if "rejection: str" in state_cell.source:
    sys.exit("ask() already calls interrupt() once.")
swap(state_cell, '    route: str             # "", "triage", or "analyst"\n',
     '    route: str             # "", "triage", or "analyst"\n'
     '    rejection: str         # why the last answer was refused; shown when the question is asked again\n')

ask_cell = cell("# --- Step 7.6: ask")
swap(ask_cell,
     '''    while True:
        answer = interrupt(request)                 # pause; resume here
        try:
            value = accept_answer(slot, expected, answer)
            break
        except (PermissionError, ValueError) as err:
            request = {**request, "rejected": str(err)}   # ask again
    return {"values": {**state["values"], slot.name: value.model_dump()},
            "asked": state["asked"] + [slot.name],
            "trail": state["trail"] + [{"event": "filled", "slot": slot.name, "source": value.source}]}
''',
     '''    if state.get("rejection"):
        request["rejected"] = state["rejection"]   # say why the last answer was refused
    answer = interrupt(request)                     # one interrupt per run of this node
    try:
        value = accept_answer(slot, expected, answer)
    except (PermissionError, ValueError) as err:   # the edge brings the run back to ask()
        return {"rejection": str(err),
                "trail": state["trail"] + [{"event": "refused", "slot": slot.name, "reason": str(err)}]}
    return {"values": {**state["values"], slot.name: value.model_dump()},
            "asked": state["asked"] + [slot.name], "rejection": "",
            "trail": state["trail"] + [{"event": "filled", "slot": slot.name, "source": value.source}]}
''')
swap(ask_cell,
     '''    return {"report": report.model_dump(), "values": {}, "asked": [], "status": "COLLECTING",
            "trail": [], "alert": None, "route": ""}''',
     '''    return {"report": report.model_dump(), "values": {}, "asked": [], "status": "COLLECTING",
            "trail": [], "alert": None, "route": "", "rejection": ""}''')

md = cell("## Step 7.6")
swap(md, "When the answer arrives, the graph resumes inside `ask()`, and",
     "When the answer arrives, LangGraph reruns `ask()` from the top, `interrupt()` returns the answer, and")
swap(md,"An answer from the wrong person, or an answer that isn't a choice, is refused and the question asked again.",
     "An answer from the wrong person, or an answer that isn't a choice, is refused. `ask()` records why, and "
     "the conditional edge sends the run back to `ask()`, which asks again with the reason attached. Each run "
     "of the node calls `interrupt()` once, because a resumed node reruns from the top.")
nbf.write(nb, SRC)
print("ask() now calls interrupt() once per run.")
