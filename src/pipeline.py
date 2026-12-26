import os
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
    RedactedItem,
    RedactResult,
    ValidationResult,
)

load_dotenv()


# =========================================================
# CÁC HÀM STUB GIẢ LẬP (Để TV4 test độc lập chiều Ngày 1)
# Khi Gia / Trí / Nam merge PR, sẽ thay bằng import thật
# =========================================================
def _stub_guard(raw_text: str, max_tokens: int) -> GuardResult:
    token_est = len(raw_text.split())
    return GuardResult(
        passed=token_est <= max_tokens and len(raw_text.strip()) > 0,
        token_count=token_est,
        max_tokens=max_tokens,
        reason="" if token_est <= max_tokens else "Exceeds max tokens",
    )


def _stub_redact(sample_id: str, raw_text: str) -> RedactResult:
    lowered = raw_text.lower()
    if "confidential" in lowered or "prod_db_password" in lowered:
        return RedactResult(
            sample_id=sample_id,
            classification="blocked",
            clean_text="",
            should_stop=True,
            redacted_items=[],
            reason="Detected blocked confidential secret",
        )
    if "sk-mock-" in lowered:
        return RedactResult(
            sample_id=sample_id,
            classification="redacted",
            clean_text=raw_text.replace("sk-mock-123456", "[REDACTED_API_KEY]"),
            should_stop=False,
            redacted_items=[RedactedItem("api_key", "[REDACTED_API_KEY]", 1)],
            reason="Redacted mock API key",
        )
    return RedactResult(
        sample_id=sample_id,
        classification="safe",
        clean_text=raw_text,
        should_stop=False,
        reason="No sensitive data detected",
    )


def _stub_build_prompt(task_type: str, clean_text: str, version: str) -> PromptResult:
    return PromptResult(
        template_id=f"{task_type}_{version}",
        version=version,
        task_type=task_type,
        system_prompt="You are a safe coding assistant. Return valid JSON only.",
        user_prompt=clean_text,
    )


def _stub_run_model(prompt: PromptResult, model_name: str, retry_hint: str = "") -> ModelRunResult:
    mock_json = (
        '{"task_type": "generate", "summary": "Calculate order discount with holiday cap.", '
        '"code": "def calc_discount(amount): return 0", '
        '"explanation": "Stub response for pipeline integration testing.", '
        '"confidence": "high"}'
    )
    return ModelRunResult(
        model_name=model_name,
        prompt_version=prompt.version,
        raw_output=mock_json,
        latency_ms=120,
        input_tokens=50,
        output_tokens=60,
        is_mock=True,
    )


def _stub_validate_json(raw_output: str, retry_count: int) -> ValidationResult:
    import json

    try:
        parsed = json.loads(raw_output)
        return ValidationResult(valid=True, parsed_data=parsed, retry_count=retry_count)
    except json.JSONDecodeError as exc:
        return ValidationResult(
            valid=False,
            error_type="syntax",
            error_detail=str(exc),
            retry_count=retry_count,
        )


def _stub_qa_gate(parsed_data: dict, task_type: str) -> QAResult:
    return QAResult(
        syntax_ok=True,
        logic_ok=True,
        tests_passed=7,
        tests_total=7,
        decision="Accept",
        notes="Stub QA passed",
    )


# =========================================================
# LUỒNG PIPELINE CHÍNH (8 BƯỚC)
# =========================================================
class SafeAIPipeline:
    def __init__(
        self,
        guard_fn: Callable = _stub_guard,
        redact_fn: Callable = _stub_redact,
        prompt_fn: Callable = _stub_build_prompt,
        runner_fn: Callable = _stub_run_model,
        validator_fn: Callable = _stub_validate_json,
        qa_fn: Callable = _stub_qa_gate,
        max_input_tokens: Optional[int] = None,
        max_json_retries: Optional[int] = None,
    ):
        self.guard_fn = guard_fn
        self.redact_fn = redact_fn
        self.prompt_fn = prompt_fn
        self.runner_fn = runner_fn
        self.validator_fn = validator_fn
        self.qa_fn = qa_fn
        self.max_input_tokens = max_input_tokens or int(os.getenv("MAX_INPUT_TOKENS", "4000"))
        self.max_json_retries = max_json_retries if max_json_retries is not None else int(os.getenv("MAX_JSON_RETRIES", "2"))

    def execute(self, request: PipelineRequest) -> list[AuditRecord]:
        records: list[AuditRecord] = []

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
            append_audit_log(rec)
            return [rec]

        # --- BƯỚC 2: Classify & Redact ---
        redact_res: RedactResult = self.redact_fn(request.sample_id, request.raw_input)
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
            append_audit_log(rec)
            return [rec]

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
                model_res = self.runner_fn(prompt_res, model_name, retry_hint)
                val_res = self.validator_fn(model_res.raw_output, attempt)
                if val_res.valid:
                    break
                retry_hint = f"Previous JSON failed ({val_res.error_type}): {val_res.error_detail}. Fix and return valid JSON."

            # Nếu hết lượt retry vẫn lỗi JSON -> Reject, không chạy QA Gate
            if not val_res or not val_res.valid or not val_res.parsed_data:
                qa_res = None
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
            append_audit_log(rec)
            records.append(rec)

        return records


if __name__ == "__main__":
    # Smoke test nhanh 3 kịch bản: safe / redacted / blocked
    pipeline = SafeAIPipeline()
    demo_cases = [
        PipelineRequest("S01", "generate", "Viết hàm tính giảm giá theo bậc đơn hàng."),
        PipelineRequest("S02", "debug", "Fix lỗi gọi API với key sk-mock-123456 giúp tôi."),
        PipelineRequest("S03", "review", "Đây là PROD_DB_PASSWORD confidential, hãy review."),
    ]
    for case in demo_cases:
        out = pipeline.execute(case)
        for r in out:
            print(f"[{r.sample_id}] class={r.classification} | stopped={r.stopped_early} | model={r.model_name} | decision={r.final_decision}")