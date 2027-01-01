"""Real LangGraph orchestration for Chapter 7's intake and optional Chapter 6 SOC graph.

There is no synthesized risk, SOC evidence, or model response here. The intake graph
uses deterministic question selection and a genuine LangGraph interrupt. The SOC
nodes run only configured, application-owned Chapter 6 handler functions.

This lab uses a single Uvicorn worker, SQLite checkpointing, and serialized graph
calls. Deploying multiple workers requires a production checkpointer and lock.
"""
from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from threading import RLock
from typing import TypedDict, Any

from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import START, END, StateGraph
from langgraph.types import Command, interrupt

from . import bridge


class IntakeState(TypedDict, total=False):
    case_id: str
    owner: str
    report: str
    question_id: str
    question: str
    version: int
    answer: str
    stage: str
    answer_trust: str
    rounds: int
    disposition: str
    review_note: str


class SocState(TypedDict, total=False):
    case_id: str
    alert: dict[str, Any]
    triage: dict[str, Any]
    investigation: dict[str, Any]
    stage: str


def create_intake_graph(saver):
    graph = StateGraph(IntakeState)

    def prepare(_state: IntakeState) -> dict:
        return {'stage': 'PREPARED'}

    def ask(state: IntakeState) -> dict:
        # Do not make external calls before interrupt(); LangGraph may replay
        # this node on resume. IDs and question wording are precomputed.
        choice = interrupt({
            'kind': 'employee_clarification',
            'question_id': state['question_id'],
            'question': state['question'],
            'recipient': state['owner'],
            'version': state['version'],
            'choices': ['Yes', 'No', 'Not sure'],
        })
        if not isinstance(choice, dict) or choice.get('question_id') != state['question_id']:
            raise ValueError('Resume question ID does not match the interrupt')
        if choice.get('answer') not in ('Yes', 'No', 'Not sure'):
            raise ValueError('Unrecognized answer')
        return {'answer': choice['answer'], 'stage': 'ANSWER_RECEIVED'}

    def review(_state: IntakeState) -> dict:
        # R15: never turn the employee's unverified claim into a CLOSE or LOW decision.
        return {'answer_trust': 'UNVERIFIED_EMPLOYEE_CLAIM', 'stage': 'AWAITING_ANALYST'}

    def analyst_review(state: IntakeState) -> dict:
        # The second human pause. The analyst escalates, closes, or asks the employee a follow-up.
        decision = interrupt({'kind': 'analyst_review', 'recipient': 'analyst', 'case_id': state['case_id'],
                              'choices': ['escalate', 'close', 'follow_up']})
        if not isinstance(decision, dict) or decision.get('decision') not in ('escalate', 'close', 'follow_up'):
            raise ValueError('Unrecognized review decision')
        if decision['decision'] == 'follow_up':
            return {'question_id': decision['question_id'], 'question': decision['question'],
                    'version': decision['version'], 'stage': 'FOLLOW_UP', 'rounds': state.get('rounds', 1) + 1}
        if decision['decision'] == 'close' and not decision.get('verified_by_analyst'):
            raise ValueError('R15: an employee claim alone never closes a case')   # the API checks first; so does the graph
        return {'disposition': decision['decision'], 'review_note': decision.get('note', ''),
                'stage': 'ESCALATED' if decision['decision'] == 'escalate' else 'CLOSED'}

    def after_review(state: IntakeState) -> str:
        return 'ask' if state['stage'] == 'FOLLOW_UP' else END

    graph.add_node('prepare', prepare)
    graph.add_node('ask', ask)
    graph.add_node('record_claim', review)
    graph.add_node('analyst_review', analyst_review)
    graph.add_edge(START, 'prepare')
    graph.add_edge('prepare', 'ask')
    graph.add_edge('ask', 'record_claim')
    graph.add_edge('record_claim', 'analyst_review')
    graph.add_conditional_edges('analyst_review', after_review, ['ask', END])
    return graph.compile(checkpointer=saver)


def create_soc_graph(saver):
    """Same topology as Chapter 6, with Chapter 6 harness functions as node adapters."""
    graph = StateGraph(SocState)

    def triage_node(state: SocState) -> dict:
        decision = bridge.triage(state['alert'], case_id=state['case_id'])
        return {'triage': decision, 'stage': 'TRIAGE_COMPLETED'}

    def route(state: SocState) -> str:
        if state['triage']['status'] == 'NEEDS_INVESTIGATION':
            return 'investigation'
        return END

    def investigation_node(state: SocState) -> dict:
        decision = bridge.investigate(state['case_id'], state['alert'], state['triage'])
        return {'investigation': decision, 'stage': 'INVESTIGATION_COMPLETED'}

    graph.add_node('triage', triage_node)
    graph.add_node('investigation', investigation_node)
    graph.add_edge(START, 'triage')
    graph.add_conditional_edges('triage', route, ['investigation', END])
    graph.add_edge('investigation', END)
    return graph.compile(checkpointer=saver)


class WorkflowService:
    def __init__(self, path: str | Path):
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(str(p), check_same_thread=False)
        self.lock = RLock()
        self.saver = SqliteSaver(self.connection)
        self.intake = create_intake_graph(self.saver)
        self.soc = create_soc_graph(self.saver)

    @staticmethod
    def config(thread_id: str):
        return {'configurable': {'thread_id': thread_id}}

    def begin(self, record: dict):
        with self.lock:
            config = self.config(record['id'])
            existing = self.intake.get_state(config)
            if existing.values and 'ask' in existing.next:
                return {'next': list(existing.next), 'status': 'WAITING_FOR_EMPLOYEE'}
            self.intake.invoke({
                'case_id': record['id'], 'owner': record['owner'],
                'report': record['report'], 'question_id': record['question_id'],
                'question': record['question'], 'version': record['version'],
            }, config)
            snapshot = self.intake.get_state(config)
            if 'ask' not in snapshot.next:
                raise RuntimeError('Expected LangGraph to pause at ask')
            return {'next': list(snapshot.next), 'status': 'WAITING_FOR_EMPLOYEE'}

    def resume(self, record: dict):
        with self.lock:
            config = self.config(record['id'])
            before = self.intake.get_state(config)
            if 'analyst_review' in before.next:
                # Retry after an interrupted HTTP response; never resume twice.
                return {'stage': 'AWAITING_ANALYST', 'already_completed': True}
            if 'ask' not in before.next:
                raise RuntimeError('No pending employee question for this thread')
            self.intake.invoke(Command(resume={
                'question_id': record['pending_question_id'],
                'answer': record['answer'],
            }), config)
            after = self.intake.get_state(config)
            if after.next != ('analyst_review',) or after.values.get('stage') != 'AWAITING_ANALYST':
                raise RuntimeError('Intake graph did not pause for analyst review as expected')
            if after.values.get('answer') != record['answer']:
                raise RuntimeError('Graph answer does not match accepted employee claim')
            return {'stage': 'AWAITING_ANALYST', 'already_completed': False}

    def review(self, record: dict, decision: dict):
        """Resume the analyst_review interrupt with the analyst's decision. Safe to retry."""
        with self.lock:
            config = self.config(record['id'])
            before = self.intake.get_state(config)
            if 'analyst_review' not in before.next:
                done = before.values.get('stage')
                if decision['decision'] == 'follow_up' and 'ask' in before.next \
                        and before.values.get('question_id') == decision['question_id']:
                    return {'stage': 'FOLLOW_UP', 'already_completed': True}
                if not before.next and done in ('ESCALATED', 'CLOSED'):
                    return {'stage': done, 'already_completed': True}
                raise RuntimeError('No pending analyst review for this thread')
            self.intake.invoke(Command(resume=decision), config)
            after = self.intake.get_state(config)
            expected = {'follow_up': ('ask',), 'escalate': (), 'close': ()}[decision['decision']]
            if after.next != expected:
                raise RuntimeError('Intake graph did not reach the expected node after review')
            return {'stage': after.values.get('stage'), 'already_completed': False}

    @staticmethod
    def shape(graph):
        """The nodes and edges LangGraph compiled, for drawing the map. No state, no data."""
        drawn = graph.get_graph()
        return {'nodes': [n for n in drawn.nodes if not n.startswith('__')],
                'edges': [[e.source, e.target, bool(e.conditional)] for e in drawn.edges]}

    def details(self, thread_id: str, soc: bool = False):
        with self.lock:
            graph = self.soc if soc else self.intake
            config = self.config(f'{thread_id}:soc' if soc else thread_id)
            snapshot = graph.get_state(config)
            if not snapshot.values:
                return {'mode': 'langgraph', 'found': False, **self.shape(graph)}
            history = []
            for item in graph.get_state_history(config, limit=16):
                history.append({
                    'step': item.metadata.get('step') if item.metadata else None,
                    'source': item.metadata.get('source') if item.metadata else None,
                    'next': list(item.next),
                })
            # Never return raw model text, private tool arguments, or checkpoint data.
            return {
                'mode': 'langgraph', 'found': True,
                'stage': snapshot.values.get('stage'),
                'next': list(snapshot.next),
                'checkpoint_steps': history,
                **self.shape(graph),
            }

    def run_soc(self, case_id: str, alert: dict):
        if not bridge.available():
            raise RuntimeError('Chapter 6 agent handlers are not configured')
        with self.lock:
            config = self.config(f'{case_id}:soc')
            current = self.soc.get_state(config)
            if current.values:
                raise RuntimeError('SOC graph has already started for this case')
            self.soc.invoke({'case_id': case_id, 'alert': alert}, config)
            after = self.soc.get_state(config)
            if after.next:
                raise RuntimeError('SOC graph did not reach END')
            return {
                'triage': after.values.get('triage'),
                'investigation': after.values.get('investigation'),
                'stage': after.values.get('stage'),
            }


_service = None
_service_lock = RLock()


def service():
    global _service
    with _service_lock:
        if _service is None:
            path = os.getenv('AEGIS_GRAPH_DB', str(Path(__file__).parent.parent / 'graph_checkpoints.sqlite3'))
            _service = WorkflowService(path)
        return _service
