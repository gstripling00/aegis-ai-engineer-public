"""Traces and metrics without content (Chapter 10), labeled with the release (Chapter 12)."""
from __future__ import annotations

from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from prometheus_client import CollectorRegistry, Counter, Histogram

ALLOWED_ATTRIBUTES = {"gen_ai.operation.name", "gen_ai.agent.name", "gen_ai.tool.name", "aegis.incident_id",
                      "aegis.decision", "aegis.route", "aegis.held", "aegis.release"}


class Telemetry:
    def __init__(self, release: str = "dev", exporter=None):
        self.release = release
        self.spans = exporter or InMemorySpanExporter()
        provider = TracerProvider()
        provider.add_span_processor(SimpleSpanProcessor(self.spans))
        self.tracer = provider.get_tracer("aegis")
        self.registry = CollectorRegistry()
        self.decisions = Counter("aegis_decisions_total", "Decisions by agent", ["agent", "decision", "release"],
                                 registry=self.registry)
        self.latency = Histogram("aegis_agent_seconds", "Agent run time", ["agent", "release"], registry=self.registry)
        self.overrides = Counter("aegis_analyst_overrides_total", "Decisions an analyst changed", ["agent", "release"],
                                 registry=self.registry)
        self.guardrail = Counter("aegis_guardrail_blocks_total", "Blocked actions and disclosures", ["check", "release"],
                                 registry=self.registry)

    @staticmethod
    def decision_of(result) -> str:
        for key in ("triage", "investigation", "execution", "route", "approval"):
            if isinstance(result, dict) and isinstance(result.get(key), dict):
                v = result[key]
                return str(v.get("status") or v.get("route") or v.get("value") or "")
        return ""

    def traced_agent(self, name: str, node):
        def run(state):
            with self.tracer.start_as_current_span(f"invoke_agent {name}") as span, \
                    self.latency.labels(name, self.release).time():
                span.set_attribute("gen_ai.operation.name", "invoke_agent")
                span.set_attribute("gen_ai.agent.name", name)
                span.set_attribute("aegis.release", self.release)
                span.set_attribute("aegis.incident_id",
                                   state.get("incident_id") or state.get("message", {}).get("message_id", ""))
                result = node(state)
                decision = self.decision_of(result)
                span.set_attribute("aegis.decision", decision)
                if decision:
                    self.decisions.labels(name, decision, self.release).inc()
                held = sum("held" in o for o in (result.get("outbound") or [])) if isinstance(result, dict) else 0
                if held:
                    span.set_attribute("aegis.held", held)
                    self.guardrail.labels("disclosure", self.release).inc(held)
                return result
        return run

    def traced_tool(self, name: str, fn):
        def run(*args):
            with self.tracer.start_as_current_span(f"execute_tool {name}") as span:
                span.set_attribute("gen_ai.operation.name", "execute_tool")
                span.set_attribute("gen_ai.tool.name", name)
                return fn(*args)
        return run

    def content_free(self) -> bool:
        return all(set(s.attributes) <= ALLOWED_ATTRIBUTES for s in self.spans.get_finished_spans())

    def sample_value(self, name: str, **labels) -> float:
        for metric in self.registry.collect():
            for s in metric.samples:
                if s.name == name and all(s.labels.get(k) == v for k, v in labels.items()):
                    return s.value
        return 0.0

    def total(self, name: str, **labels) -> float:
        return sum(s.value for m in self.registry.collect() for s in m.samples
                   if s.name == name and all(s.labels.get(k) == v for k, v in labels.items()))
