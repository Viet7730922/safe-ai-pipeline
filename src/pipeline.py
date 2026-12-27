from dataclasses import dataclass, field
import os
from pathlib import Path
from typing import Callable, Optional

from dotenv import load_dotenv

from src.audit.audit_logger import append_audit_log, create_audit_record
from src.contracts import (
    AuditRecord,
    GuardResult,
    ModelRunResult,
    PipelineRequest,
    PromptResult,
    QAResult,
    RedactResult,
    ValidationResult,
)
from src.guard.input_guard import check_input
from src.prompt.prompt_builder import build_prompt
from src.qa.qa_gate import qa_gate
from src.redact.classifier_redactor import classify_and_redact
from src.runner.model_runner import run_model
from src.validator.schema_validator import next_action, validate_response

load_dotenv()


@dataclass
class PipelineExecutionDetail:
    """Chi tiết một lượt chạy pipeline (phục vụ tổng hợp reports/)."""

    request: PipelineRequest
    guard_result: GuardResult
    redact_result: Optional[RedactResult] = None
    prompt_result: Optional[PromptResult] = None
    model_results: list[ModelRunResult] = field(default_factory=list)
    records: list[AuditRecord] = field(default_factory=list)


# =========================================================
# LUỒNG PIPELINE CHÍNH (8 BƯỚC THẬT — TV1 + TV2 + TV3 + TV4)
# =========================================================
class SafeAIPipeline:
    def __init__(
        self,
        guard_fn: Callable = check_input,
        redact_fn: Callable = classify_and_redact,
        prompt_fn: Callable = build_prompt,
        runner_fn: Callable = run_model,
        validator_fn: Callable = validate_response,
        qa_fn: Callable = qa_gate,
        max_input_tokens: Optional[int] = None,
        max_json_retries: Optional[int] = None,
        log_path: Optional[Path] = None,
    ):
        self.guard_fn = guard_fn
        self.redact_fn = redact_fn
        self.prompt_fn = prompt_fn
        self.runner_fn = runner_fn
        self.validator_fn = validator_fn
        self.qa_fn = qa_fn
        self.max_input_tokens = (
            max_input_tokens
            if max_input_tokens is not None
            else int(os.getenv("MAX_INPUT_TOKENS", "4000"))
        )
        self.max_json_retries = (
            max_json_retries
            if max_json_retries is not None
            else int(os.getenv("MAX_JSON_RETRIES", "2"))
        )
        self.log_path = log_path

    def _write_audit(self, record: AuditRecord) -> None:
        if self.log_path is not None:
            append_audit_log(record, log_path=self.log_path)
        else:
            append_audit_log(record)

    def execute(self, request: PipelineRequest) -> list[AuditRecord]:
        return self.execute_detailed(request).records

    def execute_detailed(self, request: PipelineRequest) -> PipelineExecutionDetail:
        records: list[AuditRecord] = []
        model_results: list[ModelRunResult] = []

        # --- BƯỚC 1: Input Guard ---
        guard_res: GuardResult = self.guard_fn(request.raw_input, self.max_input_tokens)
        if not guard_res.passed:
            rec = create_audit_record(
                sample_id=request.sample_id,
                task_type=request.task_type,
                classification="blocked",
                stopped_early=True,
                model_name="none",
                prompt_version=request.prompt_version,
                latency_ms=0,
                validation=None,
                qa=None,
                final_decision="Reject",
                purpose=f"Stopped at Step 1 (Input Guard): {guard_res.reason}",
            )
            self._write_audit(rec)
            return PipelineExecutionDetail(
                request=request,
                guard_result=guard_res,
                redact_result=RedactResult(
                    sample_id=request.sample_id,
                    classification="blocked",
                    clean_text="",
                    should_stop=True,
                    redacted_items=[],
                    reason=f"Input Guard không đạt: {guard_res.reason}",
                ),
                records=[rec],
            )

        # --- BƯỚC 2: Classify & Redact ---
        if self.redact_fn is classify_and_redact:
            redact_res: RedactResult = classify_and_redact(
                request.sample_id,
                request.raw_input,
                guard_result=guard_res,
            )
        else:
            redact_res = self.redact_fn(request.sample_id, request.raw_input)

        if redact_res.should_stop or redact_res.classification == "blocked":
            # Dừng pipeline ngay lập tức, KHÔNG gọi Prompt Builder hay LLM
            rec = create_audit_record(
                sample_id=request.sample_id,
                task_type=request.task_type,
                classification="blocked",
                stopped_early=True,
                model_name="none",
                prompt_version=request.prompt_version,
                latency_ms=0,
                validation=None,
                qa=None,
                final_decision="Reject",
                purpose=f"Stopped at Step 2 (Blocked): {redact_res.reason}",
            )
            self._write_audit(rec)
            return PipelineExecutionDetail(
                request=request,
                guard_result=guard_res,
                redact_result=redact_res,
                records=[rec],
            )

        # --- BƯỚC 3 & 4: Prompt Builder & Library ---
        prompt_res: PromptResult = self.prompt_fn(
            request.task_type,
            redact_res.clean_text,
            request.prompt_version,
        )

        # --- BƯỚC 5, 6, 7, 8: Chạy cho từng model ---
        models = request.models or [
            os.getenv("PRIMARY_MODEL", "gemini-2.5-flash"),
            os.getenv("SECONDARY_MODEL", "qwen3.5:4b"),
        ]

        for model_name in models:
            val_res: Optional[ValidationResult] = None
            model_res: Optional[ModelRunResult] = None
            retry_hint = ""

            # Vòng lặp retry giới hạn khi JSON không hợp lệ
            for attempt in range(self.max_json_retries + 1):
                if self.runner_fn is run_model:
                    model_res = run_model(
                        prompt_res,
                        model_name,
                        retry_hint=retry_hint,
                        use_mock=request.use_mock,
                    )
                else:
                    model_res = self.runner_fn(prompt_res, model_name, retry_hint)

                if model_res.error:
                    val_res = ValidationResult(
                        valid=False,
                        error_type="syntax",
                        error_detail=f"Model error: {model_res.error}",
                        retry_count=attempt,
                    )
                    break

                val_res = self.validator_fn(model_res.raw_output, attempt)
                action = next_action(val_res, max_retries=self.max_json_retries)
                if action != "Retry":
                    break
                retry_hint = (
                    f"Previous JSON failed ({val_res.error_type}): "
                    f"{val_res.error_detail}. Fix and return valid JSON."
                )

            if model_res is not None:
                model_results.append(model_res)

            # Nếu hết lượt retry vẫn lỗi JSON (hoặc lỗi gọi model) -> Reject, không chạy QA Gate
            if not val_res or not val_res.valid or not val_res.parsed_data:
                qa_res: Optional[QAResult] = None
                final_decision = "Reject"
            else:
                # --- BƯỚC 7: QA/QC Gate ---
                qa_res = self.qa_fn(val_res.parsed_data, request.task_type)
                final_decision = qa_res.decision

            # --- BƯỚC 8: Audit & Attribution ---
            rec = create_audit_record(
                sample_id=request.sample_id,
                task_type=request.task_type,
                classification=redact_res.classification,
                stopped_early=False,
                model_name=model_name,
                prompt_version=prompt_res.version,
                latency_ms=model_res.latency_ms if model_res else 0,
                validation=val_res,
                qa=qa_res,
                final_decision=final_decision,
            )
            self._write_audit(rec)
            records.append(rec)

        return PipelineExecutionDetail(
            request=request,
            guard_result=guard_res,
            redact_result=redact_res,
            prompt_result=prompt_res,
            model_results=model_results,
            records=records,
        )


if __name__ == "__main__":
    # Smoke test nhanh 3 kịch bản: safe / redacted / blocked (dùng --mock để chạy offline)
    pipeline = SafeAIPipeline()
    demo_cases = [
        PipelineRequest("S01", "generate", "Viết hàm tính giảm giá theo bậc đơn hàng.", use_mock=True),
        PipelineRequest("S04", "debug", "Fix lỗi gửi email xác nhận tới user@example.com từ IP 192.0.2.10.", use_mock=True),
        PipelineRequest("S08", "review", "Fix lỗi gọi API với key sk-mock-123456 giúp tôi.", use_mock=True),
    ]
    for case in demo_cases:
        out = pipeline.execute(case)
        for r in out:
            print(
                f"[{r.sample_id}] class={r.classification} | stopped={r.stopped_early} "
                f"| model={r.model_name} | decision={r.final_decision}"
            )
