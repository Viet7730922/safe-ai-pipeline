import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Optional

from src.contracts import (
    AttributionInfo,
    AuditRecord,
    ClassificationType,
    DecisionType,
    QAResult,
    TaskType,
    ValidationResult,
)


DEFAULT_LOG_PATH = Path("reports/audit_log.jsonl")


def create_audit_record(
    sample_id: str,
    task_type: TaskType,
    classification: ClassificationType,
    stopped_early: bool,
    model_name: str,
    prompt_version: str,
    latency_ms: int,
    validation: Optional[ValidationResult],
    qa: Optional[QAResult],
    final_decision: DecisionType,
    tool_name: str = "Safe AI Pipeline CLI",
    purpose: str = "",
    human_written_or_edited: str = "Pipeline auto-generated; pending human review",
) -> AuditRecord:
    attribution = AttributionInfo(
        tool=tool_name,
        model=model_name,
        prompt_version=prompt_version,
        purpose=purpose or f"AI coding assistant ({task_type})",
        human_written_or_edited=human_written_or_edited,
    )
    return AuditRecord(
        run_id=str(uuid.uuid4())[:8],
        timestamp=datetime.now().astimezone().isoformat(timespec="seconds"),
        sample_id=sample_id,
        task_type=task_type,
        classification=classification,
        stopped_early=stopped_early,
        model_name=model_name,
        prompt_version=prompt_version,
        latency_ms=latency_ms,
        validation=validation,
        qa=qa,
        final_decision=final_decision,
        attribution=attribution,
    )


def append_audit_log(
    record: AuditRecord,
    log_path: Optional[Path] = None,
) -> Path:
    target_path = Path(log_path) if log_path is not None else DEFAULT_LOG_PATH
    target_path.parent.mkdir(parents=True, exist_ok=True)
    with target_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record.to_dict(), ensure_ascii=False) + "\n")
    return target_path