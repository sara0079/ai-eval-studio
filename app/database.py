import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

DB_PATH = Path("ai_eval_studio.db")


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS eval_runs (
                run_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                suite_name TEXT NOT NULL,
                model_name TEXT NOT NULL,
                total_cases INTEGER NOT NULL,
                passed_cases INTEGER NOT NULL,
                pass_rate REAL NOT NULL,
                gate_status TEXT NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_run(summary: Dict[str, Any]) -> None:
    init_db()
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO eval_runs (
                run_id, timestamp, suite_name, model_name,
                total_cases, passed_cases, pass_rate, gate_status, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                summary["run_id"],
                summary["timestamp"],
                summary["suite_name"],
                summary["model_name"],
                summary["total_cases"],
                summary["passed_cases"],
                summary["pass_rate"],
                summary["gate_status"],
                json.dumps(summary),
            ),
        )
        conn.commit()


def list_runs(limit: int = 50) -> List[Dict[str, Any]]:
    init_db()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT payload_json FROM eval_runs ORDER BY timestamp DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [json.loads(r["payload_json"]) for r in rows]