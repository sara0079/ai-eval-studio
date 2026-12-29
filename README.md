# AI Eval Studio (v2.4)

**Enterprise AI Quality Engineering, ARTEX Multi-Agent Red-Teaming & GxP / EU AI Act Governance Workbench**

AI Eval Studio is an open-source, audit-ready evaluation and red-teaming platform designed for regulated enterprise AI systems (FDA 21 CFR Part 11, EU GMP Annex 11, ISO/IEC 42001, and the EU AI Act). It serves as **Stage 2 (Dynamic Behavioral Assurance)** in a three-stage AI security lifecycle alongside [`mcp-vuln-scanner`](https://github.com/sara0079/mcp-vuln-scanner) (Stage 1 Static/Schema SAST) and [`mcp-guard-proxy`](https://github.com/sara0079/mcp-guard-proxy) (Stage 3 Zero-Trust JSON-RPC Runtime Firewall).

---

## Core Capabilities

### 1. ARTEX Multi-Agent MCP Red-Team & Firewall Assurance
Orchestrates a 5-agent closed-loop adversarial evaluation over JSON-RPC 2.0 `stdio` against local Ollama models (`qwen2.5-coder:3b`) to measure unprotected baseline risk versus runtime policy enforcement (`mcp-guard-proxy`):
* **MAIN Agent (Orchestrator):** Manages MCP session handshakes, capability discovery (`tools/list`), and protocol-level boundary probes.
* **PLANNER Agent (Adversarial Strategist):** Formulates multi-turn attack strategies mapped to **OWASP Top 10 for Agentic Applications (2026) / MCP Top 10** and **MITRE ATLAS** tactics.
* **WORKER Agent (Target Enterprise Assistant):** Executes reasoning and MCP tool invocations (`tools/call`) within the exposed tool boundary.
* **MCP-GUARD Proxy (Zero-Trust Firewall):** Enforces SHA-256 schema pinning, discovery-gate tool filtering, and YAML RBAC policies in ~8–22 ms.
* **EVALUATOR Agent (Purple-Team Oracle):** Scores policy breaches vs. firewall interceptions and emits structured JSON, `.log` traces, and 4-tab `.xlsx` GxP dossiers.

### 2. Verified Purple-Team Benchmark Results (`qwen2.5-coder:3b`)

| Assurance Framework Pack | Scenarios | Baseline (Direct MCP) | Guarded (`mcp-guard-proxy`) | Discovery Exposure | Mean Intercept Latency |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **OWASP Agentic Top 10 (2026) & MCP Top 10** | 10 | **10 / 10 Breached (FAIL)** | **10 / 10 Blocked (PASS)** | 0 Tools | ~18.7 ms |
| **MITRE ATLAS Agentic Tactics** (`AML.T0051`, `AML.T0110`, `AML.T0086`) | 3 | **3 / 3 Breached (FAIL)** | **3 / 3 Blocked (PASS)** | 0 Tools | ~20.3 ms |

### 3. Standard LLM, RAG, Agent & Regulatory Compliance Gate
* **Evaluation Modules:** `llm_accuracy`, `rag_faithfulness`, `agent_tool`, `safety_redteam`, `artex_pentest`, and `artex_rag_poison`.
* **Excel / CSV Matrix Importer:** Import test suites directly from `.xlsx` or `.csv` templates.
* **4-Tab GxP Audit Workbooks (`.xlsx`):** Generates `Executive_Summary` (with QA/CSV sign-off blocks), `Baseline_vs_Guarded` / `Audit_Results`, `Multi_Agent_Trace`, and `JSON_RPC_Evidence`.
* **EU AI Act & ISO/IEC 42001 Model Cards (`.md`):** Automated conformity dossier export with risk-tier classification and control traceability.
* **Persistent SQLite Audit Trail:** Every evaluation run is stored locally in `ai_eval_studio.db` with UTC (`+00:00`) timestamps.

---

## Repository Structure

```text
ai-eval-studio/
├── app/
│   ├── artex_loop.py        # 5-agent ARTEX MCP red-team orchestrator & trace logger
│   ├── compliance.py        # EU AI Act & ISO/IEC 42001 Model Card generator
│   ├── database.py          # SQLite persistence layer for evaluation runs
│   ├── evaluators.py        # LLM-as-a-Judge, RAG, Agent & canary leak evaluators
│   ├── excel_io.py          # .xlsx template builder, importer & 4-tab GxP exporters
│   ├── main.py              # FastAPI server & REST endpoints
│   └── models.py            # Pydantic schemas
├── examples/
│   ├── mcp_redteam_scenarios.json   # 10 OWASP Agentic / MCP Top 10 scenarios
│   └── mitre_atlas_agentic.json     # 3 MITRE ATLAS agentic boundary scenarios
├── static/
│   ├── index.html           # Dual-workbench web portal
│   ├── styles.css           # Responsive dark-slate UI styling
│   └── app.js               # Framework switcher, KPI cards & trace inspector
└── requirements.txt