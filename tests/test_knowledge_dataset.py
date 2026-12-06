"""The Chapter 6 knowledge library and its labeled questions stay consistent."""
import importlib.util
import json
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_knowledge", ROOT / "tools" / "check_knowledge.py")
ck = importlib.util.module_from_spec(spec); spec.loader.exec_module(ck)


def test_library_and_questions_are_consistent():
    assert ck.check() == []


def test_question_set_covers_every_trap():
    questions = [json.loads(l) for l in ck.QUESTIONS.read_text().splitlines()]
    types = Counter(q["type"] for q in questions)
    for needed in ("exact", "paraphrase", "vague", "scenario", "confuser", "version",
                   "scope", "restricted", "multi", "no-answer", "adversarial", "intel",
                   "intel-not-policy", "similar-incident", "reader", "retention"):
        assert types[needed] >= 1, needed
    assert len(questions) >= 90
