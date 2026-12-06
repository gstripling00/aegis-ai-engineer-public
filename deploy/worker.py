"""Aegis worker for the local stack (Chapter 12): Postgres checkpoints, OPA gate, metrics on :9464.

Reads messages from data/mailbox.csv once and exits; a real deployment reads a queue.
"""
import os

from langgraph.checkpoint.postgres import PostgresSaver
from langgraph.checkpoint.serde.encrypted import EncryptedSerializer
from prometheus_client import start_http_server
from psycopg_pool import ConnectionPool

from aegis.routing import Message
from aegis.security import opa_gate
from aegis.sources import fetch_csv
from aegis.team import AegisTeam
from aegis.telemetry import Telemetry

RELEASE = os.environ.get("AEGIS_RELEASE", "aegis-dev")
serde = EncryptedSerializer.from_pycryptodome_aes()          # key from LANGGRAPH_AES_KEY, set by the secret store
pool = ConnectionPool(os.environ["DATABASE_URL"], max_size=10, kwargs={"autocommit": True, "prepare_threshold": 0})
checkpointer = PostgresSaver(pool, serde=serde)
checkpointer.setup()
telemetry = Telemetry(RELEASE)
start_http_server(9464, registry=telemetry.registry)
team = AegisTeam("/tmp/aegis_records.db", wrap=telemetry.traced_agent, checkpointer=checkpointer, release=RELEASE)
team.executor.gates.append(opa_gate)
for row in fetch_csv("mailbox.csv", {"message_id"}):
    final = team.handle(Message(**{k: row[k] for k in Message.model_fields}), approver=None)
    print(row["message_id"], final.get("route", {}).get("route"), (final.get("triage") or {}).get("status"))
