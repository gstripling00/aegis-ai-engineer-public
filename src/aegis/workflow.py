"""Aegis at the end of Part I: Triage and Investigation over one shared record (Chapters 5 to 7).

    from aegis import Aegis, Alert
    aegis = Aegis("aegis.db")                 # scripted model unless Ollama has gemma4:e4b
    aegis.run_incident(Alert(...))            # Triage, then Investigation when Triage asks
"""
from __future__ import annotations

from . import config
from .checks import ALLOWED
from .contracts import Access, Alert, Observation, State
from .harness import investigation_state, run_persisted
from .models import DEFAULT_MODEL, OllamaModel, ScriptedModel, ollama_has
from .ingest import Pipeline, backfill_incidents, index_memory
from .retrieval import Embedder, enable_vectors, load_library, retrieve_playbook
from .store import open_store, promote_memory, recall_memory
from .tools import EVIDENCE_TOOLS

SCOPE = "training-org"
HARNESS_CONTROLS = {"validate_decision", "GroundedDecision", "validate_grounded_decision",
                    "validate_evidence_coverage", "validate_observation", "execute_tool", "validate_final",
                    "validate_claim_trust", "check_citations"}


def choose_model(name: str = DEFAULT_MODEL):
    return OllamaModel(name) if ollama_has(name) else ScriptedModel()


class Aegis:
    def __init__(self, db_path="aegis.db", model=None, embedder=None, scope: str = SCOPE,
                 knowledge_dir=None, incidents_file=None):
        self.db = open_store(db_path)
        enable_vectors(self.db)
        self.writer = Access(scope, can_read=True, can_write=True)
        self.reader = Access(scope, can_read=True)
        self.model = model or choose_model()
        self.embed = embedder or Embedder()
        if knowledge_dir is None:
            load_library(self.db, self.embed)       # the chapter's small starter library
        else:                                       # the production path: the ingestion pipeline
            self.ingest_report = Pipeline(self.db, self.embed).run(knowledge_dir)
        if incidents_file is not None:
            backfill_incidents(self.db, self.embed, incidents_file)
        triage_skill = config.load_skill("credential-attack-triage")
        investigation_skill = config.load_skill("investigate-suspicious-login", "1.1")
        self.triage_instructions = config.load_instructions("instructions/triage-4.0.0.md")
        self.investigation_instructions = config.load_instructions("instructions/investigation.md")
        self.prompts = {"triage": config.build_prompt(self.triage_instructions, triage_skill, ALLOWED["triage"]),
                        "investigation": config.build_prompt(self.investigation_instructions, investigation_skill,
                                                             ALLOWED["investigation"])}
        self.config_ids = {"triage": config.config_id(self.triage_instructions, triage_skill),
                           "investigation": config.config_id(self.investigation_instructions, investigation_skill)}
        self.tools = {**EVIDENCE_TOOLS, "retrieve_playbook": self._retrieve,
                      "recall_incidents": lambda alert, access: recall_memory(self.db, alert, access,
                                                                               embed=self.embed)}

    def _retrieve(self, question: str) -> dict:
        try:
            return {"status": "OK", **retrieve_playbook(self.db, self.embed, question, self.reader)}
        except Exception as exc:          # report the failure; never return an empty list
            return {"status": "LOOKUP_FAILED", "error": type(exc).__name__}

    def run_triage(self, alert: Alert, observations: list[Observation] = ()) -> State:
        result, event = run_persisted(State(alert, "triage", list(observations)), self.model, self.prompts["triage"],
                                      self.db, self.writer, self.tools, self.config_ids["triage"])
        if result.outcome == "COMPLETED":
            promote_memory(self.db, event, self.writer)
        return result

    def run_investigation(self, incident_id: str) -> State | None:
        state = investigation_state(self.db, incident_id, self.writer)
        if state is None:
            return None
        result, event = run_persisted(state, self.model, self.prompts["investigation"], self.db, self.writer,
                                      self.tools, self.config_ids["investigation"])
        if result.outcome == "COMPLETED" and promote_memory(self.db, event, self.writer) == "SAVED":
            index_memory(self.db, self.embed, self.writer.scope, event)   # indexed the moment it closes
        return result

    def run_incident(self, alert: Alert, observations: list[Observation] = ()) -> dict:
        triage = self.run_triage(alert, observations)
        investigation = None
        if triage.decision and triage.decision.status == "NEEDS_INVESTIGATION":
            investigation = self.run_investigation(alert.alert_id)
        return {"triage": triage, "investigation": investigation}

    def check_config(self) -> dict[str, list[str]]:
        return {"triage": config.check_rules_for(self.triage_instructions, {"R3": "validate_evidence_coverage",
                                                                           "R15": "validate_claim_trust"},
                                                 HARNESS_CONTROLS),
                "investigation": config.check_rules_for(self.investigation_instructions,
                                                        {"R11": "execute_tool", "R12": "validate_final"},
                                                        HARNESS_CONTROLS)}
