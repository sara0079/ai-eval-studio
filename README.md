# AI Eval Studio

**Enterprise AI Quality Engineering, GxP Release Gating & ARTEX Autonomous Red-Teaming Workbench**

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Governance](https://img.shields.io/badge/Compliance-GxP%20%7C%20ISO%2042001%20%7C%20OWASP%20LLM-0F172A.svg)](#governance--security-alignment)

**AI Eval Studio** is a local-first evaluation, adversarial red-teaming, and release-gating workbench designed for regulated and enterprise AI systems (LLMs, RAG pipelines, and autonomous agents). 

Built from over 25 years of Quality Engineering and Computer System Validation (CSV / GxP) discipline, it bridges the gap between probabilistic LLM behavior and deterministic, auditable release sign-off.

---

## Architecture Overview

```mermaid
flowchart LR
    A[Excel / CSV / JSON<br/>Test Matrix] --> B[AI Eval Studio<br/>FastAPI Engine & CLI]
    B --> C{Evaluation &<br/>Security Modules}
    C --> D[LLM Accuracy &<br/>RAG Faithfulness]
    C --> E[Agent Tool<br/>Boundary Checks]
    C --> F[ARTEX Autonomous<br/>Multi-Turn Pentest]
    C --> G[Indirect RAG<br/>Metadata Poisoning]
    F & G --> H[Cryptographic Canary<br/>Tripwires Raw/B64/Hex]
    D & E & H --> I[LLM-as-a-Judge<br/>Strict JSON Auditor]
    I --> J[(SQLite Immutable<br/>Audit Trail)]
    I --> K[Styled 2-Tab .xlsx<br/>GxP Sign-Off Report]
    I --> L[CI/CD Gate<br/>Exit Code 0 / 1]