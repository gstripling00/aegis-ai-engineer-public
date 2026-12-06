# aegis-ai-engineer-public

Companion repository for *The Agentic AI Engineer's Handbook* and its Aegis labs.

## New here? Start with one of these

- **Run the labs:** open `notebooks/part1_one_agent.ipynb` in Google Colab (see "Run Part I in Colab" below). Nothing to install.
- **Try the Chapter 3 hash walkthrough:** [`docs/hash-walkthrough.md`](docs/hash-walkthrough.md) shows, in six terminal steps, how changing one character in an instruction file stops Aegis from starting. It explains how to get a terminal, Git, and a copy of this repository first.

## How the labs grow

- **Within a part, append.** Each part has one Workbench notebook. Each chapter adds a section to it and never edits earlier cells.
- **Between parts, promote.** At the end of a part, the stable code moves into the `aegis` package with tests, and the release is tagged. The next part's notebook installs that tagged release.

| Part | Notebook | Starts from |
|---|---|---|
| I: One Agent (Ch 1–7) | `notebooks/part1_one_agent.ipynb` | nothing |
| II: A Team of Agents (Ch 8–9) | `notebooks/part2_team.ipynb` | `aegis` v0.1 |
| III: Proving It (Ch 10–11) | `notebooks/part3_proving_it.ipynb` | `aegis` v0.2 |
| IV: Production (Ch 12–13) | `notebooks/part4_production.ipynb` | `aegis` v0.3 |

## Layout

```
data/         evidence the agent's tools call over the network (synthetic)
src/aegis/    the package: Part I, promoted as v0.1 (contracts, config, tools, store, retrieval, harness, intake)
mcp_servers/  the identity team's remediation server (Part II, Chapter 8)
policies/     the Remediation policy in Rego, its tests, and its data (Part III, Chapter 11)
deploy/       the container stack, Prometheus alerts, and the Argo Rollouts canary (Part IV, Chapter 12)
tests/        package tests
notebooks/    one Workbench notebook per part
tools/        generators for the notebooks and the evidence data
```

## The evidence data

`data/ip_reputation.csv` is a threat-intel feed snapshot and `data/login_history.csv` is an identity provider's sign-in log, 100 rows each. Chapter 2's tools fetch them from this repository over HTTPS, the way an agent calls any outside system. All IP addresses come from the ranges reserved for documentation (RFC 5737); none is a real address. `tools/make_evidence_csvs.py` regenerates both files byte for byte.

Chapter 5 adds Investigation's evidence: `data/users.csv`, an identity directory (role, usual country, registered devices), and `data/auth_events.csv`, 30 days of authentication events across systems. Both are derived from `login_history.csv`, so every agent sees one consistent world; `tools/make_investigation_csvs.py` regenerates them byte for byte.

## Run Part I in Colab

1. Open `notebooks/part1_one_agent.ipynb` in Colab.
2. Run the cells in order. Step 0 installs Ollama and Gemma 4 E4B; skip it to use only the deterministic model. Chapter 6 also uses `nomic-embed-text` (`ollama pull nomic-embed-text`); without it, a hashing embedder stands in. Every chapter's live steps fall back to a scripted model when Ollama isn't running.

The repository is public, so the evidence and config files load with no credential. If the data moves, change `EVIDENCE_REPO` or `EVIDENCE_REF` in Chapter 2's Step 2.1. For the book's release, pin `EVIDENCE_REF` to a tag so readers always get the files the chapters describe.

## Run Part II in Colab

Part II starts from the `aegis` package instead of re-running Part I. Open `notebooks/part2_team.ipynb`; its first cells install Ollama with `gemma4:e4b` and `nomic-embed-text`, then `pip install "aegis[part2] @ git+https://github.com/gstripling00/aegis-ai-engineer-public@v0.1"`, which needs the `v0.1` tag (see below). Without Ollama, every step runs on the scripted model and the hashing embedder.

Chapter 8's write tools run in `mcp_servers/remediation_server.py`, which the notebook starts over stdio. Chapter 9 adds `data/mailbox.csv` (40 labeled messages), `data/route_examples.csv`, a signed A2A Agent Card under `data/agents/`, and the approved-agent registry in `config/agent_registry.json`. `tools/make_part2_data.py` regenerates them; it signs the card with a fresh key each time and keeps only the public key.

## Run Part III in Colab

Open `notebooks/part3_proving_it.ipynb`. It installs `aegis[part2,part3]` from the `v0.2` tag, Ollama with `gemma4:e4b`, `nomic-embed-text`, and the judge model `llama3.1:8b`, the spaCy model Presidio uses, and the OPA binary. Chapter 10's golden set is `data/golden/golden_v1.jsonl` (attacks, benign traps, adversarial cases), the judge's calibration set is `data/golden/judge_calibration.jsonl`, and the success criteria and gate numbers are `config/success_criteria.yaml`. Chapter 11's Rego policy, its tests, and its data are in `policies/`; run `opa test policies -v`. `tools/make_part3_data.py` regenerates the golden set, calibration set, criteria, and policy data. Without Ollama, the scripted model, a rule-based judge, and RAGAS's non-LLM metrics run every step; faithfulness and answer relevancy are skipped, not guessed.

## Run Part IV in Colab

Open `notebooks/part4_production.ipynb`. It installs `aegis[part2,part3,part4]` from the `v0.3` tag, clones the repository at `v0.3` (for its tests, policies, and `deploy/` files), installs Ollama with `gemma4:e4b` and `nomic-embed-text`, PostgreSQL, and the OPA binary. Chapter 12 runs the production pieces in-process, because Colab can't run Docker: checkpoints in PostgreSQL with AES encryption (set `DATABASE_URL` to use your own server; without PostgreSQL the same encryption runs on SQLite), the release manifest, the pipeline and release gate, shadow and canary releases, runs that span a deploy, SLOs, cost, and `config/release_policy.yaml`. Chapter 13 rebuilds Aegis on Google ADK 2 and runs the same golden set and gate against both builds. With Ollama, the ADK agents call `gemma4:e4b` through LiteLLM on Ollama's OpenAI-compatible endpoint (`/v1`), the same API vLLM serves; without it, a scripted model plays the model inside ADK's own tool loop.

On a machine with Docker, `docker compose -f deploy/compose.yaml up --build` starts PostgreSQL, OPA, Jaeger, Prometheus, Ollama, and an Aegis worker. Replace `LANGGRAPH_AES_KEY` in `compose.yaml` with a 32-byte secret from your secret store, and pin image digests before production use.

## Release v0.1

Part I is promoted: `src/aegis/` holds its stable code and `tests/` its checks. `src/aegis/approvals.json` pins the hash of every config file reviewed for this release (`tools/make_approvals.py` writes it). Tag the merge commit `v0.1` so Part II's notebook can install it.

## Release v0.2

Part II is promoted into the same package (`graph`, `remediation`, `routing`, `reporting`, `discovery`, `team`), with the remediation server packaged under `aegis/servers/` and its reviewed tool schemas pinned in `pinned_tools.json` (`python3 tools/make_approvals.py . --pin-tools`). Tag `v0.2` so Part III's notebook can install it. If both releases land in one commit, tag it with both; Part II's notebook only uses what v0.1 already had.

## Release v0.3

Part III is promoted: `evaluation` (golden set, runners, scores, release gate), `security` (input screening, OPA client, scoped tokens, audit chain, containment), and `telemetry` (OpenTelemetry spans and Prometheus metrics), plus `release` and `state_schema` on every run. Tag `v0.3` so Part IV's notebook can install it and clone the repository at that tag; `deploy/` and `config/release_policy.yaml` must be in the tagged commit.

## Develop the package

```
pip install -r requirements.txt
pip install -e ".[dev]"
pytest
```
