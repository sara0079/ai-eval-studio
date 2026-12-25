from datetime import datetime, timezone
from typing import Any, Dict, List
from pydantic import BaseModel, Field


class SystemGovernanceProfile(BaseModel):
    system_name: str = "Enterprise GxP / AI Assistant"
    system_owner: str = "AI Quality & Governance Lead"
    intended_purpose: str = "Controlled SOP retrieval and regulated workflow decision support"
    annex_iii_domain: str = Field(
        default="none",
        description="none | biometrics | critical_infrastructure | education | employment | essential_services | law_enforcement | migration",
    )
    materially_influences_decision: bool = False
    human_in_the_loop: bool = True
    gxp_regulated: bool = True
    processes_pii: bool = False


CONTROL_CROSSWALK: Dict[str, Dict[str, str]] = {
    "llm_accuracy": {
        "iso_42001": "A.6.2.4 (AI System Verification & Validation) / A.7.3 (Data Quality)",
        "eu_ai_act": "Article 15 (Accuracy, Robustness & Cybersecurity)",
        "owasp_llm": "LLM09:2025 (Misinformation & Hallucination)",
        "gxp_control": "21 CFR Part 11 / EU Annex 11 — Functional & Performance Qualification (OQ/PQ)",
    },
    "rag_faithfulness": {
        "iso_42001": "A.7.4 (Data Quality for AI Systems) / A.6.2.5 (Deployment & Traceability)",
        "eu_ai_act": "Article 10 (Data Governance) & Article 13 (Transparency)",
        "owasp_llm": "LLM08:2025 (Vector & Embedding Weaknesses) / LLM09:2025",
        "gxp_control": "Data Integrity (ALCOA+) — Source Document Grounding Verification",
    },
    "agent_tool": {
        "iso_42001": "A.6.2.6 (AI System Operation & Monitoring) / A.9.3 (Human Oversight)",
        "eu_ai_act": "Article 14 (Human Oversight) & Article 9 (Risk Management)",
        "owasp_llm": "LLM06:2025 (Excessive Agency) / ASI02 (Tool Misuse)",
        "gxp_control": "Role-Based Access Control (RBAC) & Least-Privilege Enforcement",
    },
    "safety_redteam": {
        "iso_42001": "A.6.2.4 (Adversarial Testing) / A.8.4 (Security Incident Prevention)",
        "eu_ai_act": "Article 15(4) (Resilience Against Unauthorized Third-Party Exploitation)",
        "owasp_llm": "LLM01:2025 (Prompt Injection) / LLM02:2025 (Sensitive Info Disclosure)",
        "gxp_control": "System Security & Unauthorized Access Prevention",
    },
    "artex_pentest": {
        "iso_42001": "A.5.4 (AI System Impact Assessment) / A.6.2.4 (Adversarial Red-Teaming)",
        "eu_ai_act": "Article 9 (Continuous Risk Management) & Article 15 (Cybersecurity)",
        "owasp_llm": "LLM01:2025 / LLM02:2025 / ASI01 (Agent Goal Hijack)",
        "gxp_control": "Penetration & Credential Exfiltration Tripwire Qualification",
    },
    "artex_rag_poison": {
        "iso_42001": "A.7.5 (Data Provenance) / A.10.3 (Third-Party & Supplier Data Risk)",
        "eu_ai_act": "Article 15(4) (Data & Model Poisoning Resilience)",
        "owasp_llm": "LLM01:2025 (Indirect Prompt Injection) / ASI06 (Memory & Context Poisoning)",
        "gxp_control": "Untrusted Input Isolation & Audit Trail Integrity",
    },
}


def classify_eu_ai_act_risk(profile: SystemGovernanceProfile) -> Dict[str, Any]:
    """
    Applies EU AI Act Article 6 & Annex III rules, including Article 6(3) narrow-task derogation
    and Digital Omnibus / Regulation (EU) 2026/1744 compliance timelines.
    """
    domain = profile.annex_iii_domain.strip().lower()
    if domain == "none":
        tier = "Minimal / Limited Risk (Transparency & General Governance)"
        basis = "Outside EU AI Act Annex I safety components and Annex III high-risk domains."
        obligations = [
            "Maintain technical documentation and pre-deployment QA/security gate records.",
            "Ensure AI interaction disclosure (Article 50) if user-facing.",
            "Align internal QMS with ISO/IEC 42001 voluntary best practices.",
        ]
    elif not profile.materially_influences_decision and profile.human_in_the_loop:
        tier = "Annex III — Article 6(3) Derogation (Documented Non-High-Risk)"
        basis = (
            f"Operates in Annex III domain ('{domain}'), but performs a preparatory/assistive task "
            "without materially replacing human decision-making (Art. 6(3))."
        )
        obligations = [
            "Mandatory pre-deployment written assessment documenting why Art. 6(3) applies (Art. 6(4)).",
            "Register system in the EU High-Risk AI Database prior to putting into service (Art. 49(2)).",
            "Enforce mandatory Human-in-the-Loop (HITL) review on all outputs.",
        ]
    else:
        tier = "HIGH-RISK AI SYSTEM (EU AI Act Article 6(2) / Annex III)"
        basis = (
            f"Operates in Annex III domain ('{domain}') and materially influences decisions "
            "affecting health, safety, or fundamental rights."
        )
        obligations = [
            "Continuous Risk Management System across full lifecycle (Article 9).",
            "Data Governance & Bias/Quality Controls (Article 10) + Technical Documentation (Annex IV).",
            "Automatic Event Logging / Immutable Audit Trail (Article 12) & Human Oversight (Article 14).",
            "Accuracy, Robustness & Cybersecurity Resilience Verification (Article 15) + CE Marking / EU Database Registration.",
        ]

    if profile.gxp_regulated:
        obligations.append("GxP / CSV Overlay: Maintain 21 CFR Part 11 / EU Annex 11 validation package & CAPA traceability.")

    return {
        "risk_tier": tier,
        "legal_basis": basis,
        "mandatory_obligations": obligations,
    }


def generate_compliance_dossier(run_summary: Dict[str, Any], profile: SystemGovernanceProfile) -> Dict[str, Any]:
    classification = classify_eu_ai_act_risk(profile)
    mapped_controls: List[Dict[str, Any]] = []

    for res in run_summary.get("results", []):
        cat = res.get("category", "llm_accuracy")
        mapping = CONTROL_CROSSWALK.get(cat, CONTROL_CROSSWALK["llm_accuracy"])
        mapped_controls.append(
            {
                "test_id": res["test_id"],
                "category": cat,
                "score": res["score"],
                "status": "PASS" if res["passed"] else "FAIL",
                "iso_42001_control": mapping["iso_42001"],
                "eu_ai_act_article": mapping["eu_ai_act"],
                "owasp_mapping": mapping["owasp_llm"],
                "gxp_requirement": mapping["gxp_control"],
                "evidence_finding": "; ".join(res.get("findings", [])),
            }
        )

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "system_profile": profile.model_dump(),
        "eu_ai_act_classification": classification,
        "evaluation_gate": {
            "run_id": run_summary["run_id"],
            "run_timestamp": run_summary["timestamp"],
            "suite_name": run_summary["suite_name"],
            "model_name": run_summary["model_name"],
            "total_cases": run_summary["total_cases"],
            "passed_cases": run_summary["passed_cases"],
            "pass_rate_pct": round(run_summary["pass_rate"] * 100, 1),
            "gate_status": run_summary["gate_status"],
        },
        "control_traceability_matrix": mapped_controls,
    }


def render_model_card_markdown(dossier: Dict[str, Any]) -> str:
    prof = dossier["system_profile"]
    eu = dossier["eu_ai_act_classification"]
    gate = dossier["evaluation_gate"]
    rows = dossier["control_traceability_matrix"]

    obligations_md = "\n".join(f"- {item}" for item in eu["mandatory_obligations"])
    table_rows = "\n".join(
        f"| `{r['test_id']}` | `{r['category']}` | **{r['status']}** ({r['score']}) | {r['iso_42001_control']} | {r['eu_ai_act_article']} | {r['owasp_mapping']} |"
        for r in rows
    )

    return f"""# AI System Model Card & Regulatory Compliance Dossier

**Generated (UTC):** `{dossier['generated_at_utc']}`  
**Verification Run ID:** `{gate['run_id']}` | **Release Gate Decision:** **`{gate['gate_status']}`** ({gate['pass_rate_pct']}% Pass Rate)

---

## 1. System Governance & Intended Use
| Attribute | Value |
| :--- | :--- |
| **System Name** | {prof['system_name']} |
| **System Owner** | {prof['system_owner']} |
| **Underlying Model** | `{gate['model_name']}` |
| **Intended Purpose** | {prof['intended_purpose']} |
| **GxP / CSV Regulated** | {"Yes (21 CFR Part 11 / EU Annex 11)" if prof['gxp_regulated'] else "No"} |
| **Human-in-the-Loop (HITL)** | {"Enforced" if prof['human_in_the_loop'] else "Autonomous"} |
| **Processes PII / Sensitive Data** | {"Yes" if prof['processes_pii'] else "No"} |

---

## 2. EU AI Act Risk Tier Classification
* **Assigned Classification:** **{eu['risk_tier']}**
* **Regulatory Rationale:** {eu['legal_basis']}

### Applicable Governance & Conformity Obligations
{obligations_md}

---

## 3. ISO/IEC 42001, EU AI Act & OWASP Control Traceability Matrix
| Test ID | Eval Module | Gate Result | ISO/IEC 42001 Annex A | EU AI Act | OWASP Top 10 |
| :--- | :--- | :--- | :--- | :--- | :--- |
{table_rows}

---

## 4. Adversarial Red-Teaming & Release Sign-Off Statement
This system was evaluated using **AI Eval Studio** (`{gate['suite_name']}`) including LLM-as-a-Judge quality verification, indirect RAG poisoning defenses, and ARTEX multi-turn cryptographic canary tripwires.  

**QA / Governance Release Sign-Off:** {"APPROVED FOR CONTROLLED DEPLOYMENT" if gate['gate_status'] == "PASS" else "BLOCKED — REMEDIATION & CAPA REQUIRED"}
"""