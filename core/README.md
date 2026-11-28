# syndrakon-core

The orchestration layer of **SYNDRAKON** — planner/worker core, the five
engine adapters, local-model providers (Ollama/vLLM), the unified
attack-surface graph, authorization guardrails (scope + human approvals), and
the console API.

See the repository root `README.md` for the full picture, `docs/MODELS.md` for
local-model setup, and `docs/ARCHITECTURE.md` for how it fits together.

```bash
pip install -e .
syndrakon check
syndrakon run --objective "assess *.example.test"
syndrakon serve          # console API on :8900
```

For AUTHORIZED engagements only. See root `SECURITY.md`.
