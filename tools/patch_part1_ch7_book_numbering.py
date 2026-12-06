#!/usr/bin/env python3
"""Make Chapter 7 in notebooks/part1_one_agent.ipynb use the book's step and listing numbers.

Usage: python3 tools/patch_part1_ch7_book_numbering.py [notebooks/part1_one_agent.ipynb]

The book numbers Chapter 7's listings in the order they appear (7.1 to 7.11) and has ten steps,
with the front end as Step 7.10 and the tests as an unnumbered "Check your work". This script
edits only Chapter 7's cells, checks that every edit found its text exactly once, and refuses
to run twice. Rerun tools/make_chapter_labs.py afterward to rebuild the Chapter 7 lab and
ui/aegis_runtime.py.
"""
import sys
from pathlib import Path

import nbformat as nbf

SRC = Path(sys.argv[1] if len(sys.argv) > 1 else "notebooks/part1_one_agent.ipynb")
nb = nbf.read(SRC, as_version=4)
start = next(i for i, c in enumerate(nb.cells) if c.source.startswith("# Chapter 7"))
ch7 = nb.cells[start:]
if any(c.source.startswith("## Check your work") for c in ch7):
    sys.exit("Chapter 7 already uses the book's numbering.")

# (the heading line or code comment that starts the cell, old text, new text)
EDITS = [
    ("## Step 7.2b", "so the harness checks every revised plan before running it.",
     "so the harness checks every revised plan with `validate_plan()` (Listing 7.3) before running it."),
    ("# --- Step 7.2b", "# --- Step 7.2b: the plan contract, enforced ---",
     "# --- Step 7.2b: the plan contract, enforced (Listing 7.3) ---"),
    ("## Step 7.3", "(Listing 7.3)", "(Listing 7.4)"),
    ("# --- Step 7.3", "(Listing 7.3)", "(Listing 7.4)"),
    ("# --- Step 7.4", "(Listing 7.4)", "(Listing 7.5)"),
    ("## Step 7.5", "`accept_proposals()` (Listing 7.5)", "`accept_proposals()` (Listing 7.6)"),
    ("# --- Step 7.5", "(Listings 7.5 and 7.6)", "(Listing 7.6)"),
    ("## Step 7.6", "`accept_answer()` (Listing 7.8)", "`accept_answer()`, in the same cell,"),
    ("# --- Step 7.6:", "(Listings 7.7 to 7.9)", "(Listing 7.7)"),
    ("## Step 7.7", "The trust rule is Listing 7.10", "The trust rule is Listing 7.8"),
    ("# --- Step 7.7", "(Listing 7.10)", "(Listing 7.8)"),
    ("## Step 7.8b", "The service's resume endpoint is the control.",
     "The service's resume endpoint, `submit_answer()` (Listing 7.9), is the control."),
    ("# --- Step 7.8b", "(Listing 7.12)", "(Listing 7.9)"),
    ("## Step 7.9", "(Listing 7.11)", "(Listing 7.10)"),
    ("# --- Step 7.9", "(Listing 7.11)", "(Listing 7.10)"),
    ("## Step 7.10", "## Step 7.10: Evaluation — test planning and the intake",
     "## Check your work: test planning and the intake"),
    ("# --- Step 7.10", "# --- Step 7.10: planning and intake tests ---",
     "# --- Check your work: planning and intake tests ---"),
    ("## Step 7.11", "## Step 7.11: Give Aegis a front end", "## Step 7.10: Give Aegis a front end"),
    ("## Step 7.10: Give", "The browser only ever talks to the UI",
     "Listing 7.11 shows the API's two most important rules, `visible()` and the answer endpoint, "
     "from `aegis_api.py`. The browser only ever talks to the UI"),
]
for anchor, old, new in EDITS:
    cells = [c for c in ch7 if c.source.startswith(anchor)]
    assert len(cells) == 1, f"{anchor!r}: found {len(cells)} cells"
    assert cells[0].source.count(old) == 1, f"{anchor!r}: {old!r} found {cells[0].source.count(old)} times"
    cells[0].source = cells[0].source.replace(old, new)

# The front end's sub-steps and every mention of them: 7.11a to 7.11d become 7.10a to 7.10d.
renamed = 0
for c in ch7:
    if "Step 7.11" in c.source:
        renamed += c.source.count("Step 7.11")
        c.source = c.source.replace("Step 7.11", "Step 7.10")
assert renamed >= 6, f"expected the front end's sub-steps, renamed {renamed}"

leftover = [c.source.splitlines()[0] for c in ch7 if "Step 7.11" in c.source or "Listing 7.12" in c.source]
assert not leftover, f"old numbers remain in {leftover}"
nbf.write(nb, SRC)
print(f"Chapter 7 renumbered: {len(EDITS)} edits, {renamed} front-end mentions.")
