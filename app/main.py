import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from app.database import init_db, list_runs, save_run
from app.evaluators import run_case_evaluation
from app.excel_io import build_template_xlsx, export_run_to_xlsx, parse_uploaded_cases
from app.models import EvalRunRequest, EvalRunSummary, EvalTestCase

app = FastAPI(title="AI Eval Studio", version="2.0.0")
STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.on_event("startup")
def on_startup() -> None:
    init_db()


@app.get("/")
def serve_ui() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/health")
def health_check() -> dict:
    return {"status": "ok", "service": "ai-eval-studio", "version": "2.0.0"}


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

from app.compliance import SystemGovernanceProfile, generate_compliance_dossier, render_model_card_markdown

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