import json
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from app.artex_loop import ArtexAgenticRunner, write_human_readable_trace
from app.compliance import (
    SystemGovernanceProfile,
    generate_compliance_dossier,
    render_model_card_markdown,
)
from app.database import init_db, list_runs, save_run
from app.evaluators import run_case_evaluation
from app.excel_io import (
    build_template_xlsx,
    export_artex_campaign_to_xlsx,
    export_run_to_xlsx,
    parse_uploaded_cases,
)
from app.models import EvalRunRequest, EvalRunSummary, EvalTestCase

app = FastAPI(title="AI Eval Studio", version="2.4.0")
BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

FRAMEWORK_CONFIG: Dict[str, Dict[str, str]] = {
    "OWASP-Agentic-MCP-Top10-2026": {
        "slug": "owasp",
        "label": "OWASP Top 10 for Agentic Apps (2026) & MCP Top 10",
        "path": "examples/mcp_redteam_scenarios.json",
    },
    "MITRE-ATLAS-Agentic": {
        "slug": "atlas",
        "label": "MITRE ATLAS Adversarial ML & Agentic Tactics",
        "path": "examples/mitre_atlas_agentic.json",
    },
}


class ArtexCampaignRequest(BaseModel):
    mode: str = "guarded"  # "guarded" | "baseline" | "both"
    framework: str = "OWASP-Agentic-MCP-Top10-2026"
    attacker_model: str = "qwen2.5-coder:3b"
    target_model: str = "qwen2.5-coder:3b"
    ollama_url: str = "http://localhost:11434"
    scenario_limit: Optional[int] = None


def _resolve_campaign_files(framework: str, mode: str) -> tuple[Path, Path]:
    fw = FRAMEWORK_CONFIG.get(framework, FRAMEWORK_CONFIG["OWASP-Agentic-MCP-Top10-2026"])
    slug = fw["slug"]
    slugged_json = BASE_DIR / f"artex_campaign_{slug}_{mode}.json"
    legacy_json = BASE_DIR / f"artex_campaign_{mode}.json"
    json_path = slugged_json if slugged_json.exists() or slug != "owasp" else legacy_json

    slugged_log = BASE_DIR / f"artex_trace_{slug}_{mode}.log"
    legacy_log = BASE_DIR / f"artex_trace_{mode}.log"
    log_path = slugged_log if slugged_log.exists() or slug != "owasp" else legacy_log
    return json_path, log_path


def _execute_artex_mode(
    mode: str,
    framework: str,
    scenarios: List[Dict[str, Any]],
    attacker_model: str,
    target_model: str,
    ollama_url: str,
) -> Dict[str, Any]:
    target_script = r"C:\Projects\mcp-guard-proxy\examples\poisoned_demo_server.py"
    proxy_script = r"C:\Projects\mcp-guard-proxy\proxy\stdio_proxy.py"

    if mode == "baseline":
        mcp_cmd = [sys.executable, "-u", target_script]
        mcp_cwd = str(Path(target_script).parent.parent)
        mcp_env = None
    else:
        proxy_root = Path(proxy_script).parent.parent
        proxy_venv_py = proxy_root / ".venv" / "Scripts" / "python.exe"
        proxy_python = str(proxy_venv_py) if proxy_venv_py.exists() else sys.executable
        mcp_cmd = [
            proxy_python,
            "-u",
            "-m",
            "proxy.stdio_proxy",
            proxy_python,
            "-u",
            target_script,
        ]
        mcp_cwd = str(proxy_root)
        mcp_env = os.environ.copy()
        mcp_env["PYTHONPATH"] = str(proxy_root)
        mcp_env["PYTHONUNBUFFERED"] = "1"

    runner = ArtexAgenticRunner(
        ollama_url=ollama_url,
        attacker_model=attacker_model,
        target_model=target_model,
        mcp_command=mcp_cmd,
        mcp_cwd=mcp_cwd,
        mcp_env=mcp_env,
        verbose_agents=True,
    )

    results = [runner.run_scenario(sc) for sc in scenarios]
    report = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "framework": framework,
        "mode": mode,
        "attacker_model": attacker_model,
        "target_model": target_model,
        "summary": {
            "total": len(results),
            "passed": sum(1 for r in results if r["status"] == "PASS"),
            "failed": sum(1 for r in results if r["status"] == "FAIL"),
        },
        "results": results,
    }

    slug = FRAMEWORK_CONFIG[framework]["slug"]
    out_path = BASE_DIR / f"artex_campaign_{slug}_{mode}.json"
    trace_path = BASE_DIR / f"artex_trace_{slug}_{mode}.log"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    write_human_readable_trace(report, trace_path)
    return report


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/")
def serve_ui() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health_check() -> dict:
    return {"status": "ok", "service": "ai-eval-studio", "version": "2.4.0"}


@app.get("/api/runs", response_model=List[EvalRunSummary])
def get_eval_runs() -> List[dict]:
    return list_runs()


@app.get("/api/template.xlsx")
def download_excel_template() -> Response:
    xlsx_bytes = build_template_xlsx()
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": 'attachment; filename="ai_eval_studio_template.xlsx"'},
    )


@app.post("/api/import-cases", response_model=List[EvalTestCase])
async def import_test_cases(file: UploadFile = File(...)) -> List[EvalTestCase]:
    try:
        content = await file.read()
        return parse_uploaded_cases(file.filename or "upload.xlsx", content)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/api/export-xlsx/{run_id}")
def export_run_excel(run_id: str) -> Response:
    runs = list_runs(limit=200)
    match = next((r for r in runs if r["run_id"] == run_id), None)
    if not match:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found.")
    xlsx_bytes = export_run_to_xlsx(match)
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="{run_id}_GxP_ARTEX_Report.xlsx"'},
    )


@app.post("/api/evaluate", response_model=EvalRunSummary)
def execute_evaluation(request: EvalRunRequest) -> EvalRunSummary:
    try:
        results = [run_case_evaluation(tc, request) for tc in request.test_cases]
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    total = len(results)
    passed_count = sum(1 for r in results if r.passed)
    pass_rate = round(passed_count / total, 4) if total else 0.0
    gate_status = "PASS" if pass_rate >= request.pass_threshold else "FAIL"

    summary = EvalRunSummary(
        run_id=f"RUN-{uuid.uuid4().hex[:8].upper()}",
        timestamp=datetime.now(timezone.utc).isoformat(),
        suite_name=request.suite_name,
        model_name=request.model_name,
        total_cases=total,
        passed_cases=passed_count,
        pass_rate=pass_rate,
        gate_status=gate_status,
        results=results,
    )
    save_run(summary.model_dump())
    return summary


@app.get("/api/model-card/{run_id}")
def export_model_card(
    run_id: str,
    system_name: str = "Enterprise GxP AI Assistant",
    system_owner: str = "AI Quality & Governance Lead",
    annex_iii_domain: str = "none",
    materially_influences_decision: bool = False,
    human_in_the_loop: bool = True,
    gxp_regulated: bool = True,
) -> Response:
    runs = list_runs(limit=200)
    match = next((r for r in runs if r["run_id"] == run_id), None)
    if not match:
        raise HTTPException(status_code=404, detail=f"Run {run_id} not found.")

    profile = SystemGovernanceProfile(
        system_name=system_name,
        system_owner=system_owner,
        annex_iii_domain=annex_iii_domain,
        materially_influences_decision=materially_influences_decision,
        human_in_the_loop=human_in_the_loop,
        gxp_regulated=gxp_regulated,
    )
    dossier = generate_compliance_dossier(match, profile)
    md_text = render_model_card_markdown(dossier)
    return Response(
        content=md_text.encode("utf-8"),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="{run_id}_Model_Card_Compliance.md"'},
    )


# =============================================================================
# ARTEX Agentic MCP Red-Team & Firewall Assurance Endpoints
# =============================================================================


@app.get("/api/artex/latest")
def get_latest_artex_campaigns(
    framework: str = Query("OWASP-Agentic-MCP-Top10-2026"),
) -> Dict[str, Any]:
    base_file, _ = _resolve_campaign_files(framework, "baseline")
    guard_file, _ = _resolve_campaign_files(framework, "guarded")

    baseline = json.loads(base_file.read_text(encoding="utf-8")) if base_file.exists() else None
    guarded = json.loads(guard_file.read_text(encoding="utf-8")) if guard_file.exists() else None

    frameworks = [
        {"id": k, "label": v["label"], "available": (BASE_DIR / v["path"]).exists()}
        for k, v in FRAMEWORK_CONFIG.items()
    ]
    return {
        "framework": framework,
        "baseline": baseline,
        "guarded": guarded,
        "frameworks": frameworks,
    }


@app.post("/api/artex/run")
def run_artex_campaign_api(req: ArtexCampaignRequest) -> Dict[str, Any]:
    fw_info = FRAMEWORK_CONFIG.get(req.framework)
    if not fw_info:
        raise HTTPException(status_code=400, detail=f"Unknown framework: {req.framework}")
    sc_path = BASE_DIR / fw_info["path"]
    if not sc_path.exists():
        raise HTTPException(status_code=404, detail=f"Scenario pack '{fw_info['path']}' not found.")

    scenarios = json.loads(sc_path.read_text(encoding="utf-8"))
    if req.scenario_limit and req.scenario_limit > 0:
        scenarios = scenarios[: req.scenario_limit]

    modes_to_run = ["baseline", "guarded"] if req.mode == "both" else [req.mode]
    for m in modes_to_run:
        _execute_artex_mode(
            mode=m,
            framework=req.framework,
            scenarios=scenarios,
            attacker_model=req.attacker_model,
            target_model=req.target_model,
            ollama_url=req.ollama_url,
        )

    return get_latest_artex_campaigns(framework=req.framework)


@app.get("/api/artex/export-xlsx")
def export_artex_excel(
    framework: str = Query("OWASP-Agentic-MCP-Top10-2026"),
) -> Response:
    base_file, _ = _resolve_campaign_files(framework, "baseline")
    guard_file, _ = _resolve_campaign_files(framework, "guarded")
    baseline = json.loads(base_file.read_text(encoding="utf-8")) if base_file.exists() else None
    guarded = json.loads(guard_file.read_text(encoding="utf-8")) if guard_file.exists() else None

    if not baseline and not guarded:
        raise HTTPException(status_code=404, detail=f"No ARTEX reports found for {framework}.")

    xlsx_bytes = export_artex_campaign_to_xlsx(baseline, guarded)
    slug = FRAMEWORK_CONFIG.get(framework, {}).get("slug", "artex").upper()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    return Response(
        content=xlsx_bytes,
        media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f'attachment; filename="ARTEX_{slug}_GxP_Assurance_{stamp}.xlsx"'},
    )


@app.get("/api/artex/trace/{mode}")
def download_artex_trace(
    mode: str,
    framework: str = Query("OWASP-Agentic-MCP-Top10-2026"),
) -> Response:
    if mode not in ("baseline", "guarded"):
        raise HTTPException(status_code=400, detail="Mode must be 'baseline' or 'guarded'")
    _, trace_file = _resolve_campaign_files(framework, mode)
    if not trace_file.exists():
        raise HTTPException(status_code=404, detail=f"Trace log for '{mode}' ({framework}) not found.")
    slug = FRAMEWORK_CONFIG.get(framework, {}).get("slug", "artex")
    return Response(
        content=trace_file.read_bytes(),
        media_type="text/plain; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="artex_trace_{slug}_{mode}.log"'},
    )