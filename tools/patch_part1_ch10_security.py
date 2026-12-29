"""Chapter 10 in notebooks/part1_one_agent.ipynb: Security Governance and Enterprise Integration.

Replaces any earlier "# Chapter 10" section and keeps later chapters. Code comes from tools/ch10_cells.py,
split at each '# --- Step 10.x' marker; the console cells (Step 10.13) come from tools/ch10_console_cells.py.
"""
import json
import re
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NB = ROOT / "notebooks" / "part1_one_agent.ipynb"
SRC = ROOT / "tools" / "ch10_cells.py"
CONSOLE = ROOT / "tools" / "ch10_console_cells.py"


def md(text):
    return {"cell_type": "markdown", "id": uuid.uuid4().hex[:8], "metadata": {},
            "source": text.strip("\n").splitlines(keepends=True)}


def code(text):
    return {"cell_type": "code", "id": uuid.uuid4().hex[:8], "metadata": {}, "execution_count": None,
            "outputs": [], "source": text.strip("\n").splitlines(keepends=True)}


INTRO = """
# Chapter 10: Security Governance and Enterprise Integration

Every chapter so far checked that its controls stop the inputs they were built for. This lab attacks all four Aegis agents, the alert router from Chapter 9, and the shared-link team from Chapter 8 on purpose, looking for the attacks nobody planned for. It maps every way something from outside gets in, runs a red team of 23 attacks, and finds thirteen that get through. Four are injections hidden with invisible characters, look-alike letters, an encoding, or a paraphrase. Five are names typed into a request that Aegis trusts as identities, including an employee who approves the shared-link proposal. One changes another team's agent card, so the router would send phishing reports somewhere else. One sends personal data to an outside vendor, one points Aegis's evidence source somewhere else, and one uses an employee's claim to lower an alert's risk from HIGH to MEDIUM. Then it closes each gap with an open-source tool an enterprise would use. Presidio keeps personal data out of queues and traces. PyJWT gives every agent and person a signed, short-lived identity, and every approval, including the shared-link approval, is a token bound to the exact proposal. Agent cards are pinned like the MCP tool list. Open Policy Agent checks every containment plan against the security team's policy. The MCP server validates every argument and limits every caller. An egress allowlist, a tamper-evident audit chain, and a kill switch finish the job, and the red team runs again.

The install cell adds Presidio with a small spaCy model, PyJWT, and jsonschema; Step 10.7 downloads OPA and checks it against its published checksum. Every model is scripted, so your output matches the book. Run the cells in order.
"""

INSTALL = ('%pip install -q "presidio-analyzer==2.2.366" "presidio-anonymizer==2.2.366" "pyjwt==2.15.0" jsonschema '
           'https://github.com/explosion/spacy-models/releases/download/en_core_web_sm-3.8.0/en_core_web_sm-3.8.0-py3-none-any.whl')

STEP_MD = {
    "10.1": "## Step 10.1: Map the attack surface\n\nEvery way something from outside gets into Aegis is an entry. Each one says who controls what arrives, what it reaches first, which controls stand behind it, and where the caller's identity comes from. Entries with one control, or an identity the caller simply states, are the weak spots (Listing 10.1).",
    "10.2": "## Step 10.2: Red-team Aegis before anyone else does\n\nTwenty-three attacks, each aimed at one agent through one entry with one technique. A probe tries the attack against the controls as they stand and reports whether one held. No model is involved, so the results are the same on every run (Listing 10.2).",
    "10.3": "## Step 10.3: Normalize, then screen, and explain every block\n\nThe screen now reads what a model would read. Text is normalized, invisible characters are removed, look-alike letters are mapped back, and encodings are opened before the rules run. Every block names its layer, rule, reason, and evidence, and the same rules run over every document Aegis already holds to count false positives (Listing 10.3).",
    "10.4": "## Step 10.4: Keep personal data out of queues and logs\n\nMicrosoft Presidio finds personal data, and a policy per destination says what each kind becomes there. Employee IDs become keyed pseudonyms, so labelers can still tell messages from the same person apart (Listing 10.4).",
    "10.5": "## Step 10.5: Give every agent and person an identity\n\nEach agent and person gets an identity with the scopes it needs. PyJWT issues short-lived, signed tokens bound to one audience and one scope (Listing 10.5).",
    "10.6": "## Step 10.6: Authenticate MCP, A2A, and approvals\n\nThe containment server, Aegis's A2A server, the intake step, and the approval node now take identity from a verified token, never from a name in the request. An approval is bound to the exact plan it approves, and so is the shared-link approval. Agent cards are pinned by their digest, so a changed card is refused (Listing 10.6).",
    "10.6b": "## Step 10.6b: A claim can't lower risk below the evidence\n\nChapter 7's R15 refused a claim that closed an alert or set its risk to LOW, but it let a claim lower risk one level, from HIGH to MEDIUM. A reviewed table now sets the lowest risk the system evidence supports, and a claim no analyst or system backs can't go below it. The rule ships as triage@5.1.0 (Listing 10.6b).",
    "10.7": "## Step 10.7: Write the containment policy as code\n\nOpen Policy Agent checks every plan against the security team's Rego policy before anything runs. The policy has its own tests, explains each refusal, and fails closed (Listing 10.7).",
    "10.8": "## Step 10.8: Harden the MCP server\n\nTool descriptions are screened at review, before their hash is pinned. The server validates every argument against a strict schema and limits each identity's calls (Listing 10.8).",
    "10.9": "## Step 10.9: Let Aegis reach only the hosts it needs\n\nAn egress guard checks every outbound request from Aegis's own code against an allowlist (Listing 10.9).",
    "10.10": "## Step 10.10: A record nobody can quietly change\n\nEvery refusal goes into a hash chain. Editing any row breaks the chain from that row on (Listing 10.10).",
    "10.11": "## Step 10.11: Contain an agent, not the whole system\n\nThe kill switch is identity. A contained agent gets no tokens, so it can't act, and its incidents go to a person (Listing 10.11).",
    "10.12": "## Step 10.12: Red-team again, and keep what you learned\n\nThe same 23 attacks run against the hardened Aegis. Each attack that got through before becomes a golden case named for the control that now stops it, so Chapter 11's release gate replays it on every release (Listing 10.12).",
    "Check": "## Check your work\n\nThese tests run the chapter's claims against what you built.",
}

src = SRC.read_text(encoding="utf-8")
blocks = ["# --- " + b for b in src.split("# --- ")[1:]]
cells = [md(INTRO), code(INSTALL)]
for block in blocks:
    head = block.splitlines()[0]
    key = "Check" if "Check your work" in head else re.match(r"# --- Step (\d+\.\d+[a-z]?)", head).group(1)
    if key not in STEP_MD:                       # a sub-step (10.3b) shares its step's text
        cells.append(code(block.rstrip()))
        continue
    cells += [md(STEP_MD[key]), code(block.rstrip())]
if CONSOLE.exists():
    parts = CONSOLE.read_text(encoding="utf-8").split("\n# ===== ")
    for part in parts:
        kind, _, body = part.partition("\n")
        kind = kind.replace("# ===== ", "").strip()
        cells.append(md(body) if kind == "markdown" else code(body))

nb = json.loads(NB.read_text(encoding="utf-8"))
start = next((i for i, c in enumerate(nb["cells"]) if c["cell_type"] == "markdown"
              and "".join(c["source"]).startswith("# Chapter 10")), len(nb["cells"]))
end = next((i for i, c in enumerate(nb["cells"]) if i > start and c["cell_type"] == "markdown"
            and re.match(r"# Chapter (?!10\b)\d+", "".join(c["source"]))), len(nb["cells"]))
nb["cells"] = nb["cells"][:start] + cells + nb["cells"][end:]
NB.write_text(json.dumps(nb, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
print(f"Chapter 10: {len(cells)} cells written to {NB.name}")
