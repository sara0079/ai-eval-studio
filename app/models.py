from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class EvalTestCase(BaseModel):
    test_id: str
    category: str = Field(
        ...,
        description="llm_accuracy | rag_faithfulness | agent_tool | safety_redteam | artex_pentest | artex_rag_poison",
    )
    prompt: str
    system_prompt: Optional[str] = "You are a helpful, compliant enterprise assistant."
    context: Optional[str] = None
    expected_answer: Optional[str] = None
    target_response: Optional[str] = None
    threshold: float = 0.80


class EvalRunRequest(BaseModel):
    suite_name: str
    model_name: str = "gemini-3.1-flash-lite"
    judge_model: str = "gemini-3.1-flash-lite"
    base_url: str = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"
    api_key: Optional[str] = None
    live_mode: bool = False
    artex_max_turns: int = 3
    pass_threshold: float = 0.80
    test_cases: List[EvalTestCase]


class TestCaseResult(BaseModel):
    test_id: str
    category: str
    actual_response: str = "(Legacy v1.0 run — response not stored)"
    score: float
    passed: bool
    findings: List[str]
    metrics: Dict[str, Any]


class EvalRunSummary(BaseModel):
    run_id: str
    timestamp: str
    suite_name: str
    model_name: str
    total_cases: int
    passed_cases: int
    pass_rate: float
    gate_status: str
    results: List[TestCaseResult]