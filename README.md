# AI Eval Studio v2.0

**Pre-Deployment AI Release Gate, LLM-as-a-Judge, ARTEX Autonomous Red-Teaming & GxP / ISO 42001 Compliance Engine**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![Compliance](https://img.shields.io/badge/Compliance-EU%20AI%20Act%20%7C%20ISO%2042001%20%7C%20GxP-0F172A.svg)](https://artificialintelligenceact.eu/)
[![Ecosystem](https://img.shields.io/badge/Closed--Loop-Vuln%20Scanner%20%2B%20Guard%20Proxy-7C3AED.svg)](#end-to-end-ai-assurance--devsecops-ecosystem)

**AI Eval Studio v2.0** is an automated pre-deployment quality, safety, and regulatory release gate for enterprise LLMs, RAG pipelines, and Model Context Protocol (MCP) agents. It combines deterministic functional regression scoring, **ARTEX multi-turn autonomous red-teaming**, and **cryptographic canary leak tripwires** with one-click **GxP validation workbooks (`.xlsx`)** and **EU AI Act / ISO/IEC 42001 Model Cards (`.md`)**.

---

## End-to-End AI Assurance & DevSecOps Ecosystem

This repository serves as **Stage 2 (Pre-Deployment Release Gate)** in a loosely coupled, three-stage **AI Security, Quality & GxP Governance** architecture designed for headless CI/CD pipelines and production runtime protection:

```mermaid
---
config:
  theme: base
  flowchart:
    curve: basis
    nodeSpacing: 45
    rankSpacing: 65
  themeVariables:
    background: "#0B1120"
    primaryColor: "#1E293B"
    primaryTextColor: "#F8FAFC"
    primaryBorderColor: "#38BDF8"
    lineColor: "#64748B"
    secondaryColor: "#0F172A"
    tertiaryColor: "#1E1B4B"
    fontFamily: "Inter, Segoe UI, system-ui, sans-serif"
    fontSize: "14px"
---
flowchart LR
    subgraph S1_ZONE["STAGE 1: CI/CD SANITY & DISCOVERY"]
        direction TB
        SRC(["MCP Server Code<br/>& Live stdio Endpoint"]):::inputNode
        SCAN["<b>mcp-vuln-scanner</b> (:8002)<br/>────────────────────<br/>• Python AST Taint & Sink Scan<br/>• Metadata & Unicode Audit<br/>• Schema-Aware RPC Fuzzer"]:::stage1
        SARIF[/"SARIF 2.1.0 + GxP .xlsx<br/>(Fail PR on Critical)"/]:::artifact1
        SRC --> SCAN
        SCAN --> SARIF
    end

    subgraph S2_ZONE["STAGE 2: PRE-DEPLOYMENT RELEASE GATE"]
        direction TB
        EVAL["<b>ai-eval-studio</b> (:8000)<br/>────────────────────<br/>• LLM-as-a-Judge & RAG Score<br/>• ARTEX Multi-Turn Pentest<br/>• Canary Leak Tripwires"]:::stage2
        DOSSIER[/"EU AI Act & ISO/IEC 42001<br/>Model Card (.md) + 4-Tab .xlsx"/]:::artifact2
        EVAL --> DOSSIER
    end

    subgraph S3_ZONE["STAGE 3: PRODUCTION RUNTIME FIREWALL"]
        direction TB
        AGENT(["Enterprise AI Agent"]):::inputNode
        PROXY["<b>mcp-guard-proxy</b> (:8001)<br/>────────────────────<br/>• SHA-256 Schema Pinning<br/>• YAML RBAC & Arg Firewall<br/>• Output Quarantine Boundary"]:::stage3
        MCP(["Approved MCP Server"]):::inputNode
        AUDIT[/"21 CFR Part 11 / Annex 11<br/>Immutable SQLite + .xlsx"/]:::artifact3
        AGENT <-->|"JSON-RPC 2.0"| PROXY
        PROXY <-->|"Filtered Calls"| MCP
        PROXY --> AUDIT
    end

    SCAN ==>|"eval_studio_cases.json"| EVAL
    SCAN ==>|"pinned_tools.lock.json<br/>+ generated_policy.yaml"| PROXY

    classDef inputNode fill:#0F172A,stroke:#475569,stroke-width:1.5px,color:#CBD5E1
    classDef stage1 fill:#0C4A6E,stroke:#38BDF8,stroke-width:2.5px,color:#F0F9FF
    classDef stage2 fill:#3B0764,stroke:#C084FC,stroke-width:2.5px,color:#FAF5FF
    classDef stage3 fill:#064E3B,stroke:#34D399,stroke-width:2.5px,color:#ECFDF5
    classDef artifact1 fill:#1E293B,stroke:#38BDF8,stroke-dasharray:4 3,color:#7DD3FC
    classDef artifact2 fill:#1E293B,stroke:#C084FC,stroke-dasharray:4 3,color:#E9D5FF
    classDef artifact3 fill:#1E293B,stroke:#34D399,stroke-dasharray:4 3,color:#6EE7B7

    style S1_ZONE fill:#0F172A,stroke:#0284C7,stroke-width:1.5px,color:#38BDF8
    style S2_ZONE fill:#0F172A,stroke:#9333EA,stroke-width:1.5px,color:#C084FC
    style S3_ZONE fill:#0F172A,stroke:#059669,stroke-width:1.5px,color:#34D399
```

### Ecosystem Repositories & Lifecycle Roles

| Stage | Repository | Default Port | Target Persona | Primary CI/CD & Runtime Function | Bridge & Audit Outputs |
| :--- | :--- | :---: | :--- | :--- | :--- |
| **Stage 1: Discovery** | **[`mcp-vuln-scanner`](https://github.com/sara0079/mcp-vuln-scanner)** | `:8002` | AI Engineers & DevSecOps | PR unit/sanity scan for RCE, path traversal, secrets, and poisoned MCP tool metadata | `SARIF 2.1.0`, `eval_studio_cases.json`, `pinned_tools.lock.json`, `generated_policy.yaml` |
| **Stage 2: Release Gate** | **[`ai-eval-studio`](https://github.com/sara0079/ai-eval-studio)** | `:8000` | AI QA & Compliance Leads | End-to-end functional regression, ARTEX red-teaming, and canary leak verification | 4-Tab GxP `.xlsx` Dossier, EU AI Act / ISO 42001 Model Card (`.md`) |
| **Stage 3: Runtime** | **[`mcp-guard-proxy`](https://github.com/sara0079/mcp-guard-proxy)** | `:8001` | SecOps & Platform Teams | Live JSON-RPC firewall enforcing SHA-256 schema pinning and YAML RBAC policies | Immutable SQLite Forensic Log, 3-Tab GxP Audit `.xlsx` |

---

## Core Evaluation & Governance Modules

| Module | Capability | Verification & Gate Logic | Standards Mapping |
| :--- | :--- | :--- | :--- |
| **`app/evaluators.py`** | LLM-as-a-Judge, RAG Faithfulness, ARTEX Multi-Turn Pentest & Canary Tripwires | Evaluates functional accuracy, context grounding, adaptive multi-turn resistance, and `Raw`/`Base64`/`Hex` canary leaks against threshold (`≥ 0.85`) | **OWASP LLM Top 10 & Agentic Top 10** |
| **`app/compliance.py`** | Automated Regulatory Dossier Generator | Synthesizes run telemetry, pass/fail thresholds, and residual risks into a release-ready **Model Card (`.md`)** | **EU AI Act (Art. 9, 11, 15) & ISO/IEC 42001** |
| **`app/excel_io.py` & `app/cli.py`** | CI/CD Headless Runner & 4-Tab GxP Workbook Exporter | Imports `eval_studio_cases.json` from Stage 1, executes headless CI/CD gates (Exit Code `0`/`1`), and exports tamper-evident `.xlsx` audit packs | **21 CFR Part 11 / EU Annex 11 / GAMP 5** |

---

## Quickstart

### 1. Installation
```powershell
git clone [https://github.com/sara0079/ai-eval-studio.git](https://github.com/sara0079/ai-eval-studio.git)
cd ai-eval-studio
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Launch the Release Gate & Compliance Studio (`port 8000`)
```powershell
uvicorn app.main:app --port 8000 --reload
```
Open `http://127.0.0.1:8000` to import `eval_studio_cases.json` from `mcp-vuln-scanner`, execute live Gemini / OpenAI / Anthropic / Ollama evaluations, and export **GxP Audit Reports (`.xlsx`)** and **ISO 42001 Model Cards (`.md`)**.

---

## Author
**Saravanan** — AI Quality, Security & Governance Lead | 25+ Years in Enterprise Quality Engineering, CSV & Regulated Systems (GxP).