# Chapter 7 console

The Chapter 7 lab starts this console in Step 7.10. To run it on your own computer instead, from this folder:

```bash
python -m pip install -r requirements.txt
python -m pytest -q          # 19 tests: the API, the LangGraph graphs, and the connected Aegis
python start_aegis.py        # opens http://localhost:8505
```

- `app/workflow.py` is the intake graph (`prepare → ask → record_claim → analyst_review`), built with LangGraph's `interrupt()` and `Command(resume=...)` and checkpointed in SQLite, and the Chapter 6 graph (Triage, then Investigation if Triage asks for it).
- `app/api.py` (FastAPI) holds every rule: who may see a case, who may answer a question, the version check on every answer and review, and R15 on every close.
- `app/ui.py` (Streamlit) holds no rules. It shows the employee and analyst views and sends back what they click.
- `aegis_ch6_adapter.py` connects the Chapter 6 graph to the real Aegis in `aegis_runtime.py`, pinned by `aegis_runtime.sha256`. The alert comes from the authentication logs, never from the analyst's form.

The demo keys in `app/api.py` stand in for single sign-on. Use synthetic data only.
