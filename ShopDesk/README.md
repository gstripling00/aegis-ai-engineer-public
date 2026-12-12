# ShopDesk: the Handbook in customer support

ShopDesk is an online store's support desk built with the same engineering the book uses for Aegis, one section
per chapter. It's for readers who want the ideas without the security domain: tickets and refunds instead of
alerts and containment. The models are scripted and all data is synthetic, so every run gives the same results.

| File | What it is |
|---|---|
| `shopdesk_all_chapters.ipynb` | The notebook: Chapters 1 to 13, each with the concept, the code, and a run. [Open in Colab](https://colab.research.google.com/github/gstripling00/aegis-ai-engineer-public/blob/shopdesk-notebook/ShopDesk/shopdesk_all_chapters.ipynb) |
| `console/` | The ShopDesk console from the long-form video: one page per chapter, running the same code |
| `make_notebook.py` | Rebuilds the notebook from `console/shopdesk/`, the source of truth |

| Aegis | ShopDesk |
|---|---|
| Triage reads an alert | Intake reads a ticket |
| Investigation gathers evidence | Billing checks the order, the shipment, and the policy |
| Remediation proposes containment | The Refund agent proposes a refund |
| Reporting writes for each audience | Summary writes to the customer and the manager |
| An analyst approves | A support supervisor approves |

## Run the notebook

Open it in Colab and run all cells. The first cell installs LangGraph and Google's ADK; if Colab asks to restart
the runtime after installing, restart and run all again. Chapter 13 uses top-level `await`, which Colab and
Jupyter support.

## Run the console

    pip install streamlit pydantic langgraph numpy pandas google-adk
    streamlit run console/app.py --theme.base dark

## Rebuild the notebook after changing the code

    python3 make_notebook.py console/shopdesk shopdesk_all_chapters.ipynb
