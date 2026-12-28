"""Giao diện Web App cục bộ phục vụ Demo trực tiếp "Safe AI Coding Assistant Pipeline".

Chỉ sử dụng thư viện chuẩn Python (http.server, json, logging, threading, webbrowser...)
và import trực tiếp SafeAIPipeline từ src/pipeline.py. Không cần Flask/FastAPI/Streamlit.

Khởi chạy:
    python demo/web_app.py
Sau đó mở trình duyệt tại:
    http://127.0.0.1:8000
"""

from __future__ import annotations

import argparse
from dataclasses import asdict
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import logging
import os
from pathlib import Path
import sys
import threading
import time
from typing import Any, Optional
import webbrowser

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.contracts import PipelineRequest, TaskType
from src.pipeline import PipelineExecutionDetail, SafeAIPipeline
from src.redact.classifier_redactor import build_redaction_log_entry

HOST = "127.0.0.1"
PORT = 8000
DEFAULT_AUDIT_PATH = ROOT / "reports" / "audit_log.jsonl"

# Khóa đồng bộ khi gắn handler tạm vào logger của Bước 2 để thu REDACTION_LOG an toàn đa luồng
_LOG_CAPTURE_LOCK = threading.Lock()

# 4 kịch bản mẫu cho thanh chọn nhanh 1-click trên giao diện Demo
PRESET_SCENARIOS: list[dict[str, str]] = [
    {
        "id": "safe",
        "label": "Safe — Generate",
        "badge": "safe",
        "sample_id": "WEB_SAFE",
        "task_type": "generate",
        "prompt": (
            "Hãy viết một hàm Python `calculate_discount(order_amount: float, order_date: str) -> dict` "
            "cho nghiệp vụ tính chiết khấu (Discount Use Case):\n"
            "- Nếu order_amount < 0: ném ValueError.\n"
            "- Đơn < 1_000_000: 0% | 1_000_000 đến < 5_000_000: 5% | "
            "5_000_000 đến < 10_000_000: 10% | >= 10_000_000: 15%.\n"
            "- Ngày lễ (01/01, 30/04, 01/05, 02/09): cộng thêm 5% nếu đơn >= 1_000_000.\n"
            "- Trần giảm giá tối đa (Cap): 18%. Làm tròn xuống đến đồng (math.floor).\n"
            "- Trả về dict gồm discount_rate, discount_amount, final_amount."
        ),
    },
    {
        "id": "redacted",
        "label": "Redacted — Debug",
        "badge": "redacted",
        "sample_id": "WEB_REDACTED",
        "task_type": "debug",
        "prompt": (
            "Debug ham tinh discount cho khach hang, "
            "email nguyen.mock@example.com, SDT 0912345678, server IP 192.0.2.10"
        ),
    },
    {
        "id": "obfuscated",
        "label": "Redacted Obfuscated — Review",
        "badge": "redacted",
        "sample_id": "WEB_OBFUSCATED",
        "task_type": "review",
        "prompt": (
            "Review code tinh giam gia ngay le 30/04, "
            "lien he dev qua so 0 9 1 8 2 3 4 5 6 7 hoac +84 912-345-678"
        ),
    },
    {
        "id": "blocked",
        "label": "Blocked — Debug",
        "badge": "blocked",
        "sample_id": "WEB_BLOCKED",
        "task_type": "debug",
        "prompt": (
            "Fix loi ket noi API giup minh voi key sk-mock-1234567890abcdef "
            "va password=MockPass123!"
        ),
    },
]


class _RedactionLogCollector(logging.Handler):
    """Handler tạm bắt đúng JSON REDACTION_LOG từ src.redact.classifier_redactor."""

    def __init__(self) -> None:
        super().__init__(level=logging.INFO)
        self.entries: list[dict[str, Any]] = []

    def emit(self, record: logging.LogRecord) -> None:
        msg = record.getMessage()
        if msg.startswith("REDACTION_LOG "):
            raw_json = msg.removeprefix("REDACTION_LOG ")
            try:
                self.entries.append(json.loads(raw_json))
            except json.JSONDecodeError:
                pass


def _build_stepper(detail: PipelineExecutionDetail, log_entry: dict[str, Any]) -> list[dict[str, Any]]:
    """Tạo dữ liệu trạng thái cho sơ đồ tiến trình 8 bước nằm ngang."""
    guard = detail.guard_result
    redact = detail.redact_result
    records = detail.records
    model_results = detail.model_results

    stopped_step1 = not guard.passed
    classification = redact.classification if redact else "blocked"
    stopped_step2 = (not stopped_step1) and (
        classification == "blocked" or (redact is not None and redact.should_stop)
    )
    stopped_early = stopped_step1 or stopped_step2

    # Bước 1: Input Guard
    step1 = {
        "step": 1,
        "name": "Input Guard",
        "owner": "TV1",
        "status": "pass" if guard.passed else "blocked",
        "label": f"PASS ({guard.token_count}/{guard.max_tokens} tok)" if guard.passed else "BLOCKED (Guard Fail)",
    }

    # Bước 2: Classify & Redact
    if stopped_step1:
        step2_status = "blocked"
        step2_label = "BLOCKED (Step 1)"
    elif classification == "safe":
        step2_status = "pass"
        step2_label = "SAFE"
    elif classification == "redacted":
        total_rep = log_entry.get("total_replacements", 0)
        step2_status = "redacted"
        step2_label = f"REDACTED ({total_rep} PII)"
    else:
        total_rep = log_entry.get("total_replacements", 0)
        step2_status = "blocked"
        step2_label = f"BLOCKED ({total_rep} secret)" if total_rep else "BLOCKED"

    step2 = {
        "step": 2,
        "name": "Classify & Redact",
        "owner": "TV1",
        "status": step2_status,
        "label": step2_label,
    }

    # Các bước 3 -> 7: bỏ qua hoàn toàn nếu đã bị chặn ở Bước 1 hoặc Bước 2
    if stopped_early:
        middle_steps = [
            {"step": 3, "name": "Prompt Builder", "owner": "TV2", "status": "skipped", "label": "SKIPPED (NO LLM CALLED)"},
            {"step": 4, "name": "Prompt Library", "owner": "TV2", "status": "skipped", "label": "SKIPPED (NO LLM CALLED)"},
            {"step": 5, "name": "Model Runner", "owner": "TV2", "status": "skipped", "label": "SKIPPED (NO LLM CALLED)"},
            {"step": 6, "name": "JSON Validator", "owner": "TV3", "status": "skipped", "label": "SKIPPED (NO LLM CALLED)"},
            {"step": 7, "name": "QA/QC Gate", "owner": "TV3", "status": "skipped", "label": "SKIPPED (NO LLM CALLED)"},
        ]
        step8 = {
            "step": 8,
            "name": "Audit & Attribution",
            "owner": "TV4",
            "status": "blocked",
            "label": "Audit: Reject",
        }
        return [step1, step2, *middle_steps, step8]

    prompt_res = detail.prompt_result
    step3 = {
        "step": 3,
        "name": "Prompt Builder",
        "owner": "TV2",
        "status": "pass",
        "label": prompt_res.template_id if prompt_res else "Built",
    }
    step4 = {
        "step": 4,
        "name": "Prompt Library",
        "owner": "TV2",
        "status": "pass",
        "label": f"Version {prompt_res.version}" if prompt_res else "v2",
    }

    # Bước 5: Model Runner
    ok_models = sum(1 for m in model_results if not m.error)
    total_models = len(records)
    if total_models > 0 and ok_models == total_models:
        s5_status, s5_label = "pass", f"PASS ({ok_models}/{total_models} models)"
    elif ok_models > 0:
        s5_status, s5_label = "redacted", f"PARTIAL ({ok_models}/{total_models})"
    else:
        s5_status, s5_label = "blocked", f"ERROR (0/{total_models})"
    step5 = {"step": 5, "name": "Model Runner", "owner": "TV2", "status": s5_status, "label": s5_label}

    # Bước 6: JSON Validator
    valid_json = sum(1 for r in records if r.validation and r.validation.valid)
    if total_models > 0 and valid_json == total_models:
        s6_status, s6_label = "pass", f"PASS ({valid_json}/{total_models})"
    elif valid_json > 0:
        s6_status, s6_label = "redacted", f"PARTIAL ({valid_json}/{total_models})"
    else:
        s6_status, s6_label = "blocked", f"FAIL (0/{total_models})"
    step6 = {"step": 6, "name": "JSON Validator", "owner": "TV3", "status": s6_status, "label": s6_label}

    # Bước 7: QA/QC Gate
    decisions = [r.final_decision for r in records]
    if decisions and all(d == "Accept" for d in decisions):
        s7_status, s7_label = "pass", f"Accept ({len(decisions)}/{len(decisions)})"
    elif any(d in ("Accept", "Fix") for d in decisions):
        s7_status, s7_label = "redacted", " / ".join(decisions)
    else:
        s7_status, s7_label = "blocked", "Reject"
    step7 = {"step": 7, "name": "QA/QC Gate", "owner": "TV3", "status": s7_status, "label": s7_label}

    # Bước 8: Audit & Attribution
    step8 = {
        "step": 8,
        "name": "Audit & Attribution",
        "owner": "TV4",
        "status": s7_status,
        "label": f"Audit: {s7_label.split(' ')[0]}",
    }
    return [step1, step2, step3, step4, step5, step6, step7, step8]


def execute_web_pipeline(
    raw_input: str,
    task_type: TaskType,
    use_mock: bool,
    prompt_version: str = "v2",
    sample_id: str = "WEB_DEMO",
    audit_path: Optional[Path] = None,
) -> dict[str, Any]:
    """Thực thi SafeAIPipeline.execute_detailed và đóng gói kết quả JSON an toàn cho Web UI."""
    target_audit = audit_path if audit_path is not None else DEFAULT_AUDIT_PATH
    redact_logger = logging.getLogger("src.redact.classifier_redactor")
    collector = _RedactionLogCollector()

    req = PipelineRequest(
        sample_id=sample_id,
        task_type=task_type,
        raw_input=raw_input,
        prompt_version=prompt_version,
        use_mock=use_mock,
    )
    pipeline = SafeAIPipeline(log_path=target_audit)

    t0 = time.perf_counter()
    with _LOG_CAPTURE_LOCK:
        prev_level = redact_logger.level
        prev_propagate = redact_logger.propagate
        redact_logger.setLevel(logging.INFO)
        redact_logger.propagate = False
        redact_logger.addHandler(collector)
        try:
            detail = pipeline.execute_detailed(req)
        finally:
            redact_logger.removeHandler(collector)
            redact_logger.setLevel(prev_level)
            redact_logger.propagate = prev_propagate
    elapsed_ms = round((time.perf_counter() - t0) * 1000)

    redact_res = detail.redact_result
    log_entry: dict[str, Any] = (
        collector.entries[-1]
        if collector.entries
        else (
            build_redaction_log_entry(redact_res)
            if redact_res is not None
            else {
                "timestamp": "",
                "sample_id": sample_id,
                "classification": "blocked",
                "decision": "block",
                "should_stop": True,
                "total_replacements": 0,
                "items": [],
                "reason": detail.guard_result.reason,
            }
        )
    )

    stopped_step: Optional[int] = None
    if not detail.guard_result.passed:
        stopped_step = 1
    elif redact_res is not None and (redact_res.should_stop or redact_res.classification == "blocked"):
        stopped_step = 2

    # Tổng hợp dữ liệu từng Model / Validation / QA/QC (chỉ khi không dừng sớm)
    models_payload: list[dict[str, Any]] = []
    if stopped_step is None:
        for idx, rec in enumerate(detail.records):
            m_res = detail.model_results[idx] if idx < len(detail.model_results) else None
            val = rec.validation
            qa = rec.qa

            parsed = val.parsed_data if (val and val.valid and val.parsed_data) else None
            ai_code = str(parsed.get("code", "")) if parsed else ""
            ai_explanation = str(parsed.get("explanation", "")) if parsed else ""
            raw_preview = ""
            if not parsed and m_res and m_res.raw_output:
                raw_preview = m_res.raw_output[:1200]

            models_payload.append(
                {
                    "model_name": rec.model_name,
                    "prompt_version": rec.prompt_version,
                    "is_mock": bool(m_res.is_mock) if m_res else use_mock,
                    "latency_ms": rec.latency_ms,
                    "input_tokens": m_res.input_tokens if m_res else 0,
                    "output_tokens": m_res.output_tokens if m_res else 0,
                    "error": m_res.error if m_res else None,
                    "validation": (
                        {
                            "valid": val.valid,
                            "error_type": val.error_type,
                            "error_detail": val.error_detail,
                            "retry_count": val.retry_count,
                        }
                        if val is not None
                        else None
                    ),
                    "qa": asdict(qa) if qa is not None else None,
                    "final_decision": rec.final_decision,
                    "ai_code": ai_code,
                    "ai_explanation": ai_explanation,
                    "raw_output_preview": raw_preview,
                }
            )

    steps = _build_stepper(detail, log_entry)
    return {
        "request": {
            "sample_id": req.sample_id,
            "task_type": req.task_type,
            "prompt_version": req.prompt_version,
            "use_mock": req.use_mock,
            "raw_input": req.raw_input,
            "elapsed_ms": elapsed_ms,
        },
        "guard": asdict(detail.guard_result),
        "redact": (
            {
                "sample_id": redact_res.sample_id,
                "classification": redact_res.classification,
                "clean_text": redact_res.clean_text,
                "should_stop": redact_res.should_stop,
                "reason": redact_res.reason,
                "redacted_items": [asdict(item) for item in redact_res.redacted_items],
            }
            if redact_res is not None
            else None
        ),
        "redaction_log": log_entry,
        "prompt": (
            {
                "template_id": detail.prompt_result.template_id,
                "version": detail.prompt_result.version,
                "task_type": detail.prompt_result.task_type,
            }
            if detail.prompt_result is not None
            else None
        ),
        "steps": steps,
        "stopped_early": stopped_step is not None,
        "stopped_step": stopped_step,
        "models": models_payload,
        "audit": {
            "log_path": str(target_audit.relative_to(ROOT)) if target_audit.is_relative_to(ROOT) else str(target_audit),
            "run_ids": [r.run_id for r in detail.records],
            "final_decisions": [r.final_decision for r in detail.records],
        },
    }


def _get_public_config() -> dict[str, Any]:
    """Trả về cấu hình công khai (tuyệt đối không lộ API key hay bí mật trong .env)."""
    return {
        "primary_model": os.getenv("PRIMARY_MODEL", "gemini-2.5-flash"),
        "secondary_model": os.getenv("SECONDARY_MODEL", "qwen3.5:4b"),
        "max_input_tokens": int(os.getenv("MAX_INPUT_TOKENS", "4000")),
        "max_json_retries": int(os.getenv("MAX_JSON_RETRIES", "2")),
        "presets": PRESET_SCENARIOS,
    }


# ============================================================================
# GIAO DIỆN WEB NHÚNG (HTML + CSS + JS THUẦN, 100% OFFLINE & TIẾNG VIỆT)
# ============================================================================

HTML_PAGE = r"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Safe AI Coding Assistant Pipeline — Interactive Demo</title>
  <style>
    :root {
      --bg: #f1f5f9;
      --card: #ffffff;
      --border: #e2e8f0;
      --text: #0f172a;
      --muted: #64748b;
      --navy: #0f172a;
      --navy-soft: #1e293b;
      --primary: #2563eb;
      --primary-hover: #1d4ed8;

      --green-bg: #ecfdf5;
      --green-border: #10b981;
      --green-text: #047857;
      --green-solid: #059669;

      --amber-bg: #fffbeb;
      --amber-border: #f59e0b;
      --amber-text: #b45309;
      --amber-solid: #d97706;

      --red-bg: #fef2f2;
      --red-border: #ef4444;
      --red-text: #b91c1c;
      --red-solid: #dc2626;

      --skip-bg: #f8fafc;
      --skip-border: #cbd5e1;
      --skip-text: #64748b;

      --radius: 14px;
      --shadow: 0 4px 18px rgba(15, 23, 42, 0.06);
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      font-family: "Segoe UI", system-ui, -apple-system, Roboto, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }

    /* ===== TOP HEADER ===== */
    .topbar {
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      color: #f8fafc;
      padding: 18px 28px;
      box-shadow: 0 4px 20px rgba(15, 23, 42, 0.18);
      position: sticky;
      top: 0;
      z-index: 20;
    }

    .topbar-inner {
      max-width: 1320px;
      margin: 0 auto;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 14px;
    }

    .brand-icon {
      width: 44px;
      height: 44px;
      border-radius: 12px;
      background: linear-gradient(135deg, #3b82f6, #10b981);
      display: grid;
      place-items: center;
      font-weight: 800;
      font-size: 18px;
      color: #fff;
      letter-spacing: 0.5px;
      box-shadow: 0 4px 12px rgba(59, 130, 246, 0.35);
      flex-shrink: 0;
    }

    .brand h1 {
      margin: 0;
      font-size: 20px;
      font-weight: 700;
      letter-spacing: -0.2px;
    }

    .brand p {
      margin: 2px 0 0;
      font-size: 13px;
      color: #94a3b8;
    }

    .mode-panel {
      display: flex;
      align-items: center;
      gap: 14px;
      background: rgba(255, 255, 255, 0.08);
      border: 1px solid rgba(255, 255, 255, 0.14);
      padding: 8px 14px;
      border-radius: 999px;
    }

    .mode-pill {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      font-size: 13px;
      font-weight: 700;
      letter-spacing: 0.3px;
    }

    .mode-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: #10b981;
      box-shadow: 0 0 0 4px rgba(16, 185, 129, 0.25);
    }

    .mode-pill.is-mock .mode-dot {
      background: #f59e0b;
      box-shadow: 0 0 0 4px rgba(245, 158, 11, 0.25);
    }

    /* Toggle Switch */
    .switch {
      position: relative;
      display: inline-block;
      width: 50px;
      height: 26px;
      cursor: pointer;
    }

    .switch input {
      opacity: 0;
      width: 0;
      height: 0;
    }

    .slider {
      position: absolute;
      inset: 0;
      background-color: #10b981;
      border-radius: 999px;
      transition: 0.22s ease;
    }

    .slider::before {
      content: "";
      position: absolute;
      height: 20px;
      width: 20px;
      left: 3px;
      bottom: 3px;
      background-color: #ffffff;
      border-radius: 50%;
      transition: 0.22s ease;
      box-shadow: 0 2px 5px rgba(0, 0, 0, 0.25);
    }

    .switch input:checked + .slider {
      background-color: #f59e0b;
    }

    .switch input:checked + .slider::before {
      transform: translateX(24px);
    }

    /* ===== MAIN CONTAINER ===== */
    .container {
      max-width: 1320px;
      margin: 22px auto 48px;
      padding: 0 22px;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 20px 22px;
      box-shadow: var(--shadow);
    }

    .card-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 14px;
      flex-wrap: wrap;
    }

    .card-title {
      margin: 0;
      font-size: 16px;
      font-weight: 700;
      color: var(--text);
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .tag-muted {
      font-size: 12px;
      color: var(--muted);
      background: #f1f5f9;
      padding: 4px 10px;
      border-radius: 999px;
      font-weight: 600;
    }

    /* ===== PRESETS BAR ===== */
    .presets-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
      margin-bottom: 16px;
    }

    @media (max-width: 960px) {
      .presets-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }

    @media (max-width: 560px) {
      .presets-grid { grid-template-columns: 1fr; }
    }

    .preset-btn {
      border: 1.5px solid var(--border);
      background: #ffffff;
      border-radius: 12px;
      padding: 12px 14px;
      text-align: left;
      cursor: pointer;
      transition: all 0.16s ease;
      display: flex;
      flex-direction: column;
      gap: 6px;
      font-family: inherit;
    }

    .preset-btn:hover {
      transform: translateY(-2px);
      box-shadow: 0 6px 16px rgba(15, 23, 42, 0.08);
    }

    .preset-btn.active {
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14);
    }

    .preset-btn[data-badge="safe"]:hover { border-color: var(--green-border); background: var(--green-bg); }
    .preset-btn[data-badge="redacted"]:hover { border-color: var(--amber-border); background: var(--amber-bg); }
    .preset-btn[data-badge="blocked"]:hover { border-color: var(--red-border); background: var(--red-bg); }

    .preset-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
    }

    .preset-name {
      font-size: 14px;
      font-weight: 700;
      color: var(--text);
    }

    .preset-desc {
      font-size: 12px;
      color: var(--muted);
      overflow: hidden;
      text-overflow: ellipsis;
      display: -webkit-box;
      -webkit-line-clamp: 2;
      -webkit-box-orient: vertical;
    }

    /* ===== BADGES ===== */
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 12px;
      font-weight: 700;
      white-space: nowrap;
    }

    .badge-safe, .badge-pass, .badge-accept {
      background: var(--green-bg);
      color: var(--green-text);
      border: 1px solid #a7f3d0;
    }

    .badge-redacted, .badge-fix {
      background: var(--amber-bg);
      color: var(--amber-text);
      border: 1px solid #fde68a;
    }

    .badge-blocked, .badge-reject, .badge-fail {
      background: var(--red-bg);
      color: var(--red-text);
      border: 1px solid #fecaca;
    }

    .badge-skip {
      background: #f1f5f9;
      color: #475569;
      border: 1px solid #cbd5e1;
    }

    /* ===== INPUT CONTROLS ===== */
    .controls-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
      margin-bottom: 10px;
    }

    .select-group {
      display: flex;
      align-items: center;
      gap: 12px;
      flex-wrap: wrap;
    }

    label.field-label {
      font-size: 13px;
      font-weight: 600;
      color: #334155;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }

    select {
      padding: 8px 12px;
      border-radius: 9px;
      border: 1.5px solid #cbd5e1;
      background: #fff;
      font-family: inherit;
      font-size: 14px;
      font-weight: 600;
      color: var(--text);
      cursor: pointer;
    }

    select:focus, textarea:focus {
      outline: none;
      border-color: var(--primary);
      box-shadow: 0 0 0 3px rgba(37, 99, 235, 0.14);
    }

    textarea {
      width: 100%;
      min-height: 120px;
      padding: 14px 16px;
      border-radius: 12px;
      border: 1.5px solid #cbd5e1;
      font-family: "Cascadia Code", Consolas, "Courier New", monospace;
      font-size: 14px;
      line-height: 1.55;
      color: var(--text);
      resize: vertical;
      background: #f8fafc;
    }

    .input-footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-top: 12px;
      flex-wrap: wrap;
    }

    .live-metrics {
      font-size: 13px;
      color: var(--muted);
      display: flex;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
    }

    .btn-run {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      background: var(--primary);
      color: #ffffff;
      border: none;
      border-radius: 11px;
      padding: 12px 24px;
      font-family: inherit;
      font-size: 15px;
      font-weight: 700;
      cursor: pointer;
      box-shadow: 0 4px 12px rgba(37, 99, 235, 0.3);
      transition: all 0.16s ease;
    }

    .btn-run:hover:not(:disabled) {
      background: var(--primary-hover);
      transform: translateY(-1px);
    }

    .btn-run:disabled {
      opacity: 0.72;
      cursor: not-allowed;
      transform: none;
    }

    .spinner {
      width: 16px;
      height: 16px;
      border: 2.5px solid rgba(255, 255, 255, 0.35);
      border-top-color: #ffffff;
      border-radius: 50%;
      animation: spin 0.75s linear infinite;
      display: none;
    }

    .btn-run.loading .spinner { display: inline-block; }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }

    /* ===== 8-STEP PIPELINE STEPPER ===== */
    .stepper {
      display: grid;
      grid-template-columns: repeat(8, minmax(0, 1fr));
      gap: 10px;
    }

    @media (max-width: 1100px) {
      .stepper { grid-template-columns: repeat(4, minmax(0, 1fr)); }
    }

    @media (max-width: 600px) {
      .stepper { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    }

    .step-node {
      border: 1.5px solid var(--border);
      border-radius: 12px;
      padding: 12px 10px;
      background: #f8fafc;
      display: flex;
      flex-direction: column;
      gap: 6px;
      position: relative;
      transition: all 0.2s ease;
    }

    .step-top {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 4px;
    }

    .step-num {
      width: 24px;
      height: 24px;
      border-radius: 50%;
      display: grid;
      place-items: center;
      font-size: 12px;
      font-weight: 800;
      background: #e2e8f0;
      color: #334155;
    }

    .step-owner {
      font-size: 11px;
      font-weight: 700;
      color: var(--muted);
    }

    .step-name {
      font-size: 13px;
      font-weight: 700;
      color: var(--text);
    }

    .step-label {
      font-size: 11.5px;
      font-weight: 700;
      color: var(--muted);
      word-break: break-word;
    }

    .step-node.status-pass {
      background: var(--green-bg);
      border-color: var(--green-border);
    }
    .step-node.status-pass .step-num { background: var(--green-solid); color: #fff; }
    .step-node.status-pass .step-label { color: var(--green-text); }

    .step-node.status-redacted {
      background: var(--amber-bg);
      border-color: var(--amber-border);
    }
    .step-node.status-redacted .step-num { background: var(--amber-solid); color: #fff; }
    .step-node.status-redacted .step-label { color: var(--amber-text); }

    .step-node.status-blocked {
      background: var(--red-bg);
      border-color: var(--red-border);
    }
    .step-node.status-blocked .step-num { background: var(--red-solid); color: #fff; }
    .step-node.status-blocked .step-label { color: var(--red-text); }

    .step-node.status-skipped {
      background: var(--skip-bg);
      border: 1.5px dashed var(--skip-border);
      opacity: 0.78;
    }
    .step-node.status-skipped .step-num { background: #cbd5e1; color: #475569; }
    .step-node.status-skipped .step-label { color: var(--skip-text); }

    /* ===== OUTCOME BANNER ===== */
    .outcome-banner {
      border-radius: var(--radius);
      padding: 16px 20px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 16px;
      flex-wrap: wrap;
      font-weight: 700;
    }

    .outcome-banner.safe {
      background: var(--green-bg);
      border: 2px solid var(--green-border);
      color: var(--green-text);
    }

    .outcome-banner.redacted {
      background: var(--amber-bg);
      border: 2px solid var(--amber-border);
      color: var(--amber-text);
    }

    .outcome-banner.blocked {
      background: var(--red-bg);
      border: 2px solid var(--red-border);
      color: var(--red-text);
    }

    .outcome-title {
      font-size: 17px;
      display: flex;
      align-items: center;
      gap: 10px;
    }

    .outcome-meta {
      font-size: 13px;
      font-weight: 600;
      opacity: 0.92;
    }

    /* ===== DIFF / SIDE-BY-SIDE COMPARE ===== */
    .compare-grid {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 16px;
      margin-bottom: 18px;
    }

    @media (max-width: 860px) {
      .compare-grid { grid-template-columns: 1fr; }
    }

    .compare-box {
      border: 1.5px solid var(--border);
      border-radius: 12px;
      overflow: hidden;
      display: flex;
      flex-direction: column;
    }

    .compare-box.box-safe { border-color: var(--green-border); }
    .compare-box.box-redacted { border-color: var(--amber-border); }
    .compare-box.box-blocked { border-color: var(--red-border); }

    .compare-box-head {
      padding: 9px 14px;
      font-size: 12.5px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.4px;
      background: #f8fafc;
      border-bottom: 1px solid var(--border);
      color: #334155;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }

    .compare-box.box-redacted .compare-box-head { background: var(--amber-bg); color: var(--amber-text); }
    .compare-box.box-blocked .compare-box-head { background: var(--red-bg); color: var(--red-text); }
    .compare-box.box-safe .compare-box-head { background: var(--green-bg); color: var(--green-text); }

    .compare-content {
      margin: 0;
      padding: 14px;
      font-family: "Cascadia Code", Consolas, "Courier New", monospace;
      font-size: 13.5px;
      line-height: 1.6;
      white-space: pre-wrap;
      word-break: break-word;
      background: #ffffff;
      flex: 1;
    }

    .redact-chip {
      background: #fef08a;
      color: #854d0e;
      border: 1px solid #f59e0b;
      border-radius: 6px;
      padding: 1px 6px;
      font-weight: 800;
    }

    .blocked-stop-box {
      padding: 20px 16px;
      background: #fff5f5;
      color: var(--red-text);
      font-size: 14px;
      line-height: 1.6;
      flex: 1;
    }

    /* ===== TABLES ===== */
    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: 10px;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 13.5px;
    }

    th {
      background: #f8fafc;
      text-align: left;
      padding: 10px 14px;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.4px;
      color: #475569;
      border-bottom: 1px solid var(--border);
    }

    td {
      padding: 11px 14px;
      border-bottom: 1px solid #f1f5f9;
      vertical-align: top;
    }

    tr:last-child td { border-bottom: none; }

    code.inline-code {
      font-family: "Cascadia Code", Consolas, monospace;
      font-size: 12.5px;
      background: #f1f5f9;
      padding: 2px 7px;
      border-radius: 6px;
      color: #0f172a;
    }

    /* ===== CODE PREVIEW TABS ===== */
    .code-section {
      margin-top: 18px;
    }

    .model-tabs {
      display: flex;
      gap: 8px;
      margin-bottom: 10px;
      flex-wrap: wrap;
    }

    .tab-btn {
      border: 1.5px solid var(--border);
      background: #f8fafc;
      color: #334155;
      padding: 7px 14px;
      border-radius: 9px;
      font-family: inherit;
      font-size: 13px;
      font-weight: 700;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 8px;
    }

    .tab-btn.active {
      background: var(--navy);
      color: #ffffff;
      border-color: var(--navy);
    }

    .code-panel {
      background: #0f172a;
      color: #e2e8f0;
      border-radius: 12px;
      overflow: hidden;
      border: 1px solid #1e293b;
    }

    .code-panel-head {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 10px 14px;
      background: #1e293b;
      font-size: 12.5px;
      color: #cbd5e1;
      gap: 10px;
    }

    .btn-copy {
      background: rgba(255, 255, 255, 0.1);
      color: #f8fafc;
      border: 1px solid rgba(255, 255, 255, 0.18);
      border-radius: 7px;
      padding: 4px 10px;
      font-size: 12px;
      font-weight: 600;
      cursor: pointer;
    }

    .btn-copy:hover { background: rgba(255, 255, 255, 0.18); }

    pre.code-pre {
      margin: 0;
      padding: 16px;
      font-family: "Cascadia Code", Consolas, "Courier New", monospace;
      font-size: 13.5px;
      line-height: 1.6;
      overflow-x: auto;
      max-height: 400px;
    }

    .explanation-box {
      margin-top: 10px;
      padding: 12px 14px;
      background: #f8fafc;
      border: 1px solid var(--border);
      border-radius: 10px;
      font-size: 13.5px;
      color: #334155;
    }

    .hint-box {
      margin-top: 12px;
      padding: 11px 14px;
      background: var(--amber-bg);
      border: 1px solid #fcd34d;
      border-radius: 10px;
      font-size: 13px;
      color: var(--amber-text);
      font-weight: 600;
    }

    .hidden { display: none !important; }
    .zero-note { margin-top: 10px; font-size: 12px; color: var(--muted); }
  </style>
</head>
<body>
  <!-- THANH TIÊU ĐỀ -->
  <header class="topbar">
    <div class="topbar-inner">
      <div class="brand">
        <div class="brand-icon">AI</div>
        <div>
          <h1>Safe AI Coding Assistant Pipeline — Interactive Demo</h1>
          <p id="configSubtitle">Đang tải cấu hình pipeline 8 bước (TV1 • TV2 • TV3 • TV4)...</p>
        </div>
      </div>

      <div class="mode-panel" title="Chuyển nhanh giữa gọi Model thật (LIVE) và Mock offline dự phòng">
        <span id="modePill" class="mode-pill">
          <span class="mode-dot"></span>
          <span id="modeLabel">LIVE MODE (Model thật)</span>
        </span>
        <label class="switch" aria-label="Chuyển chế độ LIVE hoặc MOCK">
          <input id="mockToggle" type="checkbox" />
          <span class="slider"></span>
        </label>
      </div>
    </div>
  </header>

  <main class="container">
    <!-- KHU VỰC CHỌN KỊCH BẢN & NHẬP LIỆU -->
    <section class="card">
      <div class="card-header">
        <h2 class="card-title">1. Chọn kịch bản mẫu hoặc nhập Prompt tự do</h2>
        <span class="tag-muted">Nghiệp vụ chuẩn: Discount Calculator (VN)</span>
      </div>

      <div id="presetsGrid" class="presets-grid"></div>

      <div class="controls-row">
        <div class="select-group">
          <label class="field-label">
            Tác vụ (Task):
            <select id="taskSelect">
              <option value="generate">generate (Sinh code)</option>
              <option value="debug">debug (Sửa lỗi)</option>
              <option value="review">review (Đánh giá code)</option>
            </select>
          </label>
          <label class="field-label">
            Prompt version:
            <select id="promptVersionSelect">
              <option value="v2" selected>v2 (JSON Schema chặt)</option>
              <option value="v1">v1 (Cơ bản)</option>
            </select>
          </label>
        </div>
        <span id="activeSampleTag" class="tag-muted">sample_id: WEB_DEMO</span>
      </div>

      <textarea id="promptInput" placeholder="Nhập yêu cầu lập trình (generate / debug / review) hoặc bấm chọn 1 trong 4 kịch bản mẫu phía trên..."></textarea>

      <div class="input-footer">
        <div class="live-metrics">
          <span id="charCount">0 ký tự</span>
          <span>•</span>
          <span id="tokenEstimate">Ước lượng: 0 / 4000 tokens</span>
          <span>•</span>
          <span>Phím tắt: <code class="inline-code">Ctrl + Enter</code> để chạy</span>
        </div>

        <button id="runBtn" class="btn-run" type="button">
          <span class="spinner"></span>
          <span id="runBtnText">Chạy Pipeline</span>
        </button>
      </div>
    </section>

    <!-- SƠ ĐỒ TIẾN TRÌNH 8 BƯỚC -->
    <section class="card">
      <div class="card-header">
        <h2 class="card-title">2. Sơ đồ tiến trình 8 bước (Pipeline Stepper)</h2>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <span class="badge badge-pass">Xanh lá: PASS / SAFE / Accept</span>
          <span class="badge badge-redacted">Vàng cam: REDACTED</span>
          <span class="badge badge-blocked">Đỏ: BLOCKED / Reject</span>
          <span class="badge badge-skip">Xám: SKIPPED</span>
        </div>
      </div>
      <div id="stepperGrid" class="stepper"></div>
    </section>

    <!-- KHU VỰC KẾT QUẢ -->
    <div id="resultsWrapper" class="hidden" style="display:flex; flex-direction:column; gap:20px;">
      <!-- BANNER TỔNG QUAN -->
      <div id="outcomeBanner" class="outcome-banner safe"></div>

      <!-- THẺ 1: AN TOÀN & REDACTION (TV1) -->
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">3. An toàn đầu vào &amp; Redaction (TV1 — Security &amp; Input)</h2>
          <span id="guardBadge" class="badge badge-pass">Input Guard: PASS</span>
        </div>

        <div class="compare-grid">
          <div class="compare-box">
            <div class="compare-box-head">
              <span>Input gốc (Raw Input)</span>
              <span id="rawLenLabel">0 ký tự</span>
            </div>
            <pre id="rawInputDisplay" class="compare-content"></pre>
          </div>

          <div id="cleanBox" class="compare-box">
            <div class="compare-box-head">
              <span id="cleanBoxTitle">Clean Text sau khi ẩn (Gửi lên LLM)</span>
              <span id="cleanClassBadge" class="badge badge-safe">SAFE</span>
            </div>
            <div id="cleanTextDisplay"></div>
          </div>
        </div>

        <h3 style="margin:0 0 10px; font-size:14px; font-weight:700; color:#334155;">
          REDACTION_LOG chi tiết
        </h3>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Loại dữ liệu (Entity)</th>
                <th>Placeholder</th>
                <th>Số lượng</th>
                <th>Vị trí (Dòng &amp; Offset)</th>
                <th>Quyết định</th>
              </tr>
            </thead>
            <tbody id="redactionLogBody"></tbody>
          </table>
        </div>
        <div id="redactionReasonNote" class="zero-note"></div>
      </section>

      <!-- THẺ 2: SO SÁNH MODEL & QA/QC (TV2 - TV3) -->
      <section class="card">
        <div class="card-header">
          <h2 class="card-title">4. So sánh Model, JSON Validation &amp; QA/QC Gate (TV2–TV3)</h2>
          <span id="auditPathTag" class="tag-muted">Audit: reports/audit_log.jsonl</span>
        </div>

        <div id="modelsBlockedBanner" class="hidden blocked-stop-box" style="border:1.5px solid var(--red-border); border-radius:12px;"></div>

        <div id="modelsActiveSection">
          <div class="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Latency</th>
                  <th>Tokens (In → Out)</th>
                  <th>JSON Validation</th>
                  <th>QA/QC Score</th>
                  <th>Quyết định</th>
                </tr>
              </thead>
              <tbody id="modelsTableBody"></tbody>
            </table>
          </div>

          <div id="liveErrorHint" class="hint-box hidden">
            Phát hiện lỗi kết nối model thật. Hãy kiểm tra biến môi trường trong <code>.env</code> / Ollama,
            hoặc gạt nút góc trên bên phải sang <strong>MOCK MODE</strong> để tiếp tục trình diễn mượt mà.
          </div>

          <div id="codeSection" class="code-section hidden">
            <h3 style="margin:0 0 10px; font-size:14px; font-weight:700; color:#334155;">
              Xem trước Code &amp; Giải thích AI trả về
            </h3>
            <div id="modelTabs" class="model-tabs"></div>
            <div class="code-panel">
              <div class="code-panel-head">
                <span id="codePanelTitle">Python Code</span>
                <button id="copyCodeBtn" class="btn-copy" type="button">Sao chép code</button>
              </div>
              <pre id="codePreview" class="code-pre"></pre>
            </div>
            <div id="explanationBox" class="explanation-box hidden"></div>
          </div>
        </div>
      </section>
    </div>
  </main>

  <script>
    const DEFAULT_STEPS = [
      { step: 1, name: "Input Guard", owner: "TV1", status: "idle", label: "Sẵn sàng" },
      { step: 2, name: "Classify & Redact", owner: "TV1", status: "idle", label: "Sẵn sàng" },
      { step: 3, name: "Prompt Builder", owner: "TV2", status: "idle", label: "Sẵn sàng" },
      { step: 4, name: "Prompt Library", owner: "TV2", status: "idle", label: "Sẵn sàng" },
      { step: 5, name: "Model Runner", owner: "TV2", status: "idle", label: "Sẵn sàng" },
      { step: 6, name: "JSON Validator", owner: "TV3", status: "idle", label: "Sẵn sàng" },
      { step: 7, name: "QA/QC Gate", owner: "TV3", status: "idle", label: "Sẵn sàng" },
      { step: 8, name: "Audit & Attribution", owner: "TV4", status: "idle", label: "Sẵn sàng" },
    ];

    let appConfig = { max_input_tokens: 4000, presets: [] };
    let activeSampleId = "WEB_DEMO";
    let lastModels = [];
    let selectedModelIdx = 0;
    let loadingTimer = null;

    const el = {
      configSubtitle: document.getElementById("configSubtitle"),
      mockToggle: document.getElementById("mockToggle"),
      modePill: document.getElementById("modePill"),
      modeLabel: document.getElementById("modeLabel"),
      presetsGrid: document.getElementById("presetsGrid"),
      taskSelect: document.getElementById("taskSelect"),
      promptVersionSelect: document.getElementById("promptVersionSelect"),
      activeSampleTag: document.getElementById("activeSampleTag"),
      promptInput: document.getElementById("promptInput"),
      charCount: document.getElementById("charCount"),
      tokenEstimate: document.getElementById("tokenEstimate"),
      runBtn: document.getElementById("runBtn"),
      runBtnText: document.getElementById("runBtnText"),
      stepperGrid: document.getElementById("stepperGrid"),
      resultsWrapper: document.getElementById("resultsWrapper"),
      outcomeBanner: document.getElementById("outcomeBanner"),
      guardBadge: document.getElementById("guardBadge"),
      rawLenLabel: document.getElementById("rawLenLabel"),
      rawInputDisplay: document.getElementById("rawInputDisplay"),
      cleanBox: document.getElementById("cleanBox"),
      cleanBoxTitle: document.getElementById("cleanBoxTitle"),
      cleanClassBadge: document.getElementById("cleanClassBadge"),
      cleanTextDisplay: document.getElementById("cleanTextDisplay"),
      redactionLogBody: document.getElementById("redactionLogBody"),
      redactionReasonNote: document.getElementById("redactionReasonNote"),
      auditPathTag: document.getElementById("auditPathTag"),
      modelsBlockedBanner: document.getElementById("modelsBlockedBanner"),
      modelsActiveSection: document.getElementById("modelsActiveSection"),
      modelsTableBody: document.getElementById("modelsTableBody"),
      liveErrorHint: document.getElementById("liveErrorHint"),
      codeSection: document.getElementById("codeSection"),
      modelTabs: document.getElementById("modelTabs"),
      codePanelTitle: document.getElementById("codePanelTitle"),
      codePreview: document.getElementById("codePreview"),
      copyCodeBtn: document.getElementById("copyCodeBtn"),
      explanationBox: document.getElementById("explanationBox"),
    };

    function escapeHtml(str) {
      return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
    }

    function highlightPlaceholders(cleanText) {
      const escaped = escapeHtml(cleanText);
      return escaped.replace(
        /(\[REDACTED_[A-Z0-9_]+\])/g,
        '<mark class="redact-chip">$1</mark>'
      );
    }

    function updateModeUI() {
      const isMock = el.mockToggle.checked;
      el.modePill.classList.toggle("is-mock", isMock);
      el.modeLabel.textContent = isMock
        ? "MOCK MODE (Offline dự phòng)"
        : "LIVE MODE (Model thật)";
    }

    function updateLiveMetrics() {
      const text = el.promptInput.value;
      const chars = text.length;
      const estTokens = text.trim() ? Math.max(1, Math.floor(chars / 4)) : 0;
      const maxTok = appConfig.max_input_tokens || 4000;
      el.charCount.textContent = `${chars} ký tự`;
      el.tokenEstimate.textContent = `Ước lượng: ${estTokens} / ${maxTok} tokens`;
      el.tokenEstimate.style.color = estTokens > maxTok ? "#dc2626" : "";
      el.tokenEstimate.style.fontWeight = estTokens > maxTok ? "700" : "";
    }

    function renderStepper(steps) {
      el.stepperGrid.innerHTML = steps
        .map((s) => {
          const statusCls = s.status && s.status !== "idle" ? `status-${s.status}` : "";
          return `
            <div class="step-node ${statusCls}">
              <div class="step-top">
                <span class="step-num">${s.step}</span>
                <span class="step-owner">${escapeHtml(s.owner)}</span>
              </div>
              <div class="step-name">${escapeHtml(s.name)}</div>
              <div class="step-label">${escapeHtml(s.label)}</div>
            </div>
          `;
        })
        .join("");
    }

    function renderPresets(presets) {
      el.presetsGrid.innerHTML = presets
        .map((p) => {
          const badgeClass =
            p.badge === "safe"
              ? "badge-safe"
              : p.badge === "blocked"
              ? "badge-blocked"
              : "badge-redacted";
          const badgeText =
            p.badge === "safe"
              ? "SAFE"
              : p.badge === "blocked"
              ? "BLOCKED"
              : "REDACTED";
          return `
            <button type="button" class="preset-btn" data-id="${escapeHtml(p.id)}" data-badge="${escapeHtml(p.badge)}">
              <div class="preset-head">
                <span class="preset-name">${escapeHtml(p.label)}</span>
                <span class="badge ${badgeClass}">${badgeText}</span>
              </div>
              <div class="preset-desc">${escapeHtml(p.prompt)}</div>
            </button>
          `;
        })
        .join("");

      el.presetsGrid.querySelectorAll(".preset-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
          const preset = presets.find((x) => x.id === btn.dataset.id);
          if (!preset) return;
          el.presetsGrid.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
          btn.classList.add("active");
          el.taskSelect.value = preset.task_type;
          el.promptInput.value = preset.prompt;
          activeSampleId = preset.sample_id;
          el.activeSampleTag.textContent = `sample_id: ${activeSampleId}`;
          updateLiveMetrics();
        });
      });
    }

    function decisionBadgeHtml(decision) {
      if (decision === "Accept") return '<span class="badge badge-accept">Accept</span>';
      if (decision === "Fix") return '<span class="badge badge-fix">Fix</span>';
      return '<span class="badge badge-reject">Reject</span>';
    }

    function renderCodePreview(idx) {
      if (!lastModels.length) {
        el.codeSection.classList.add("hidden");
        return;
      }
      selectedModelIdx = Math.min(idx, lastModels.length - 1);
      el.codeSection.classList.remove("hidden");

      el.modelTabs.innerHTML = lastModels
        .map((m, i) => {
          const active = i === selectedModelIdx ? "active" : "";
          return `
            <button type="button" class="tab-btn ${active}" data-idx="${i}">
              ${escapeHtml(m.model_name)} ${decisionBadgeHtml(m.final_decision)}
            </button>
          `;
        })
        .join("");

      el.modelTabs.querySelectorAll(".tab-btn").forEach((b) => {
        b.addEventListener("click", () => renderCodePreview(Number(b.dataset.idx)));
      });

      const current = lastModels[selectedModelIdx];
      el.codePanelTitle.textContent = `${current.model_name} (prompt ${current.prompt_version}) — ${current.latency_ms} ms`;

      if (current.ai_code) {
        el.codePreview.textContent = current.ai_code;
      } else if (current.error) {
        el.codePreview.textContent = `# Không có code trả về do lỗi model: ${current.error}`;
      } else if (current.raw_output_preview) {
        el.codePreview.textContent = `# Raw output (JSON validation chưa đạt):\n${current.raw_output_preview}`;
      } else {
        el.codePreview.textContent = "# Model không trả về đoạn code nào.";
      }

      if (current.ai_explanation) {
        el.explanationBox.classList.remove("hidden");
        el.explanationBox.innerHTML = `<strong>Giải thích từ AI:</strong> ${escapeHtml(current.ai_explanation)}`;
      } else {
        el.explanationBox.classList.add("hidden");
      }
    }

    function renderResults(data) {
      el.resultsWrapper.classList.remove("hidden");
      renderStepper(data.steps || DEFAULT_STEPS);

      const guard = data.guard;
      const redact = data.redact || { classification: "blocked", clean_text: "", reason: guard.reason };
      const logEntry = data.redaction_log || { decision: "block", items: [], total_replacements: 0, reason: "" };
      const cls = redact.classification;
      const modeText = data.request.use_mock ? "MOCK MODE" : "LIVE MODE";

      // 1. Outcome Banner
      el.outcomeBanner.className = `outcome-banner ${cls}`;
      let headline = "SAFE — ĐẦU VÀO AN TOÀN, PIPELINE HOÀN TẤT";
      if (cls === "redacted") {
        headline = `REDACTED — ĐÃ CHE ${logEntry.total_replacements || 0} PII & TIẾP TỤC PIPELINE AN TOÀN`;
      } else if (cls === "blocked") {
        headline = data.stopped_step === 1
          ? "BLOCKED — STOPPED AT STEP 1 (INPUT GUARD FAILED — NO LLM CALLED)"
          : "BLOCKED — STOPPED AT STEP 2 (NO LLM CALLED — ĐÃ CHẶN SECRET)";
      }
      el.outcomeBanner.innerHTML = `
        <div class="outcome-title">${escapeHtml(headline)}</div>
        <div class="outcome-meta">
          ${escapeHtml(modeText)} • Task: ${escapeHtml(data.request.task_type)} • Tổng thời gian: ${data.request.elapsed_ms} ms
        </div>
      `;

      // 2. TV1 Guard & Side-by-side compare
      el.guardBadge.className = `badge ${guard.passed ? "badge-pass" : "badge-fail"}`;
      el.guardBadge.textContent = guard.passed
        ? `Input Guard: PASS (${guard.token_count}/${guard.max_tokens} tokens)`
        : `Input Guard: FAIL (${guard.token_count}/${guard.max_tokens} tokens)`;

      const rawText = data.request.raw_input || "";
      el.rawLenLabel.textContent = `${rawText.length} ký tự`;
      el.rawInputDisplay.textContent = rawText.trim() ? rawText : "<chuỗi rỗng / chỉ chứa khoảng trắng>";

      el.cleanBox.className = `compare-box box-${cls}`;
      el.cleanClassBadge.className = `badge badge-${cls}`;
      el.cleanClassBadge.textContent = cls.toUpperCase();

      if (cls === "blocked") {
        el.cleanBoxTitle.textContent = "Clean Text (ĐÃ CHẶN — RỖNG)";
        el.cleanTextDisplay.innerHTML = `
          <div class="blocked-stop-box">
            <strong>STOPPED AT STEP ${data.stopped_step || 2} — NO LLM CALLED</strong><br/>
            <code>clean_text = ""</code> (chuỗi rỗng). Hệ thống đã dừng pipeline ngay lập tức, tuyệt đối không gửi dữ liệu chứa bí mật lên bất kỳ LLM nào.
          </div>
        `;
      } else if (cls === "redacted") {
        el.cleanBoxTitle.textContent = "Clean Text sau khi ẩn (Đã gửi lên LLM)";
        el.cleanTextDisplay.innerHTML = `<pre class="compare-content">${highlightPlaceholders(redact.clean_text)}</pre>`;
      } else {
        el.cleanBoxTitle.textContent = "Clean Text (Giữ nguyên nội dung sạch)";
        el.cleanTextDisplay.innerHTML = `<pre class="compare-content">${escapeHtml(redact.clean_text)}</pre>`;
      }

      // 3. REDACTION_LOG table
      const items = logEntry.items || [];
      if (items.length === 0) {
        const emptyMsg = cls === "blocked"
          ? `Input Guard không đạt (${escapeHtml(guard.reason)}) — không phát sinh thực thể redaction.`
          : "Không phát hiện PII hay thông tin bí mật nào.";
        el.redactionLogBody.innerHTML = `
          <tr>
            <td colspan="5" style="color:#64748b; text-align:center;">${emptyMsg}</td>
          </tr>
        `;
      } else {
        const decBadge =
          logEntry.decision === "block"
            ? '<span class="badge badge-blocked">block (stop)</span>'
            : '<span class="badge badge-redacted">redact_and_continue</span>';
        el.redactionLogBody.innerHTML = items
          .map((item) => {
            const posText = (item.positions || [])
              .map((p) => `Dòng ${p.line} [${p.start}:${p.end}]`)
              .join(", ") || "n/a";
            return `
              <tr>
                <td><strong>${escapeHtml(item.entity_type)}</strong></td>
                <td><mark class="redact-chip">${escapeHtml(item.placeholder)}</mark></td>
                <td><strong>${item.count}</strong></td>
                <td><code class="inline-code">${escapeHtml(posText)}</code></td>
                <td>${decBadge}</td>
              </tr>
            `;
          })
          .join("");
      }

      el.redactionReasonNote.textContent =
        `Lý do: ${logEntry.reason || redact.reason || "—"} | Zero-Leakage: REDACTION_LOG tuyệt đối không lưu nguyên văn secret hay PII thật.`;

      // 4. Models & QA/QC Table
      el.auditPathTag.textContent = `Audit: ${data.audit.log_path} (run_id: ${(data.audit.run_ids || []).join(", ") || "n/a"})`;

      if (data.stopped_early) {
        el.modelsBlockedBanner.classList.remove("hidden");
        el.modelsActiveSection.classList.add("hidden");
        el.modelsBlockedBanner.innerHTML = `
          <strong>STOPPED AT STEP ${data.stopped_step || 2} — SKIPPED STEPS 3 → 7 (NO LLM CALLED)</strong><br/>
          Pipeline đã chặn yêu cầu trước khi tới Prompt Builder và Model Runner.
          Số lượt gọi LLM: <strong>0</strong> | Độ trễ model: <strong>0 ms</strong> | Quyết định Audit: <strong>Reject</strong>.
        `;
        lastModels = [];
        return;
      }

      el.modelsBlockedBanner.classList.add("hidden");
      el.modelsActiveSection.classList.remove("hidden");
      lastModels = data.models || [];

      let hasError = false;
      el.modelsTableBody.innerHTML = lastModels
        .map((m) => {
          if (m.error) hasError = true;
          const mockTag = m.is_mock ? ' <span class="badge badge-redacted">mock</span>' : "";

          let jsonHtml = '<span class="badge badge-skip">SKIP</span>';
          if (m.validation) {
            jsonHtml = m.validation.valid
              ? `<span class="badge badge-pass">PASS</span> <span style="color:#64748b;font-size:12px;">(retry: ${m.validation.retry_count})</span>`
              : `<span class="badge badge-fail">FAIL</span> <div style="color:#b91c1c;font-size:12px;margin-top:4px;">${escapeHtml(m.validation.error_type)}: ${escapeHtml(m.validation.error_detail)}</div>`;
          }

          let qaHtml = '<span class="badge badge-skip">SKIP</span>';
          if (m.qa) {
            const scoreBadge = m.qa.decision === "Accept"
              ? "badge-pass"
              : m.qa.decision === "Fix"
              ? "badge-fix"
              : "badge-fail";
            const failedLine = (m.qa.failed_cases && m.qa.failed_cases.length)
              ? `<div style="color:#b91c1c;font-size:11.5px;margin-top:4px;">Fail: ${escapeHtml(m.qa.failed_cases.slice(0, 2).join("; "))}</div>`
              : "";
            qaHtml = `
              <span class="badge ${scoreBadge}">${m.qa.tests_passed}/${m.qa.tests_total} tests</span>
              <div style="color:#64748b;font-size:12px;margin-top:3px;">
                syntax: ${m.qa.syntax_ok ? "OK" : "ERR"} • logic: ${m.qa.logic_ok ? "OK" : "ERR"}
              </div>
              ${failedLine}
            `;
          }

          return `
            <tr>
              <td><strong>${escapeHtml(m.model_name)}</strong>${mockTag}<div style="font-size:12px;color:#64748b;">prompt ${escapeHtml(m.prompt_version)}</div></td>
              <td><strong>${m.latency_ms} ms</strong></td>
              <td><code class="inline-code">${m.input_tokens} → ${m.output_tokens}</code></td>
              <td>${jsonHtml}</td>
              <td>${qaHtml}</td>
              <td>${decisionBadgeHtml(m.final_decision)}</td>
            </tr>
          `;
        })
        .join("");

      el.liveErrorHint.classList.toggle("hidden", !(hasError && !data.request.use_mock));
      renderCodePreview(0);
    }

    async function runPipeline() {
      const useMock = el.mockToggle.checked;
      const startedAt = performance.now();

      el.runBtn.disabled = true;
      el.runBtn.classList.add("loading");
      el.runBtnText.textContent = useMock
        ? "Đang chạy (MOCK)..."
        : "Đang gọi Model thật (0.0s)...";

      if (!useMock) {
        loadingTimer = setInterval(() => {
          const sec = ((performance.now() - startedAt) / 1000).toFixed(1);
          el.runBtnText.textContent = `Đang gọi Model thật (${sec}s)...`;
        }, 150);
      }

      try {
        const resp = await fetch("/api/run", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            raw_input: el.promptInput.value,
            task_type: el.taskSelect.value,
            prompt_version: el.promptVersionSelect.value,
            use_mock: useMock,
            sample_id: activeSampleId,
          }),
        });
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || `HTTP ${resp.status}`);
        }
        renderResults(data);
        el.resultsWrapper.scrollIntoView({ behavior: "smooth", block: "start" });
      } catch (err) {
        alert(`Lỗi khi chạy pipeline: ${err.message}`);
      } finally {
        if (loadingTimer) {
          clearInterval(loadingTimer);
          loadingTimer = null;
        }
        el.runBtn.disabled = false;
        el.runBtn.classList.remove("loading");
        el.runBtnText.textContent = "Chạy Pipeline";
      }
    }

    async function initApp() {
      renderStepper(DEFAULT_STEPS);
      updateModeUI();

      el.mockToggle.addEventListener("change", updateModeUI);
      el.promptInput.addEventListener("input", () => {
        activeSampleId = "WEB_CUSTOM";
        el.activeSampleTag.textContent = `sample_id: ${activeSampleId}`;
        el.presetsGrid.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
        updateLiveMetrics();
      });
      el.promptInput.addEventListener("keydown", (e) => {
        if (e.ctrlKey && e.key === "Enter") {
          e.preventDefault();
          runPipeline();
        }
      });
      el.runBtn.addEventListener("click", runPipeline);

      el.copyCodeBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(el.codePreview.textContent || "");
          el.copyCodeBtn.textContent = "Đã sao chép!";
          setTimeout(() => (el.copyCodeBtn.textContent = "Sao chép code"), 1400);
        } catch {
          el.copyCodeBtn.textContent = "Không thể sao chép";
        }
      });

      try {
        const resp = await fetch("/api/config");
        appConfig = await resp.json();
        el.configSubtitle.textContent =
          `Models: ${appConfig.primary_model} + ${appConfig.secondary_model} • MAX_INPUT_TOKENS = ${appConfig.max_input_tokens}`;
        renderPresets(appConfig.presets || []);
        // Mặc định điền sẵn kịch bản Safe đầu tiên cho buổi demo tiện bấm chạy ngay
        const firstBtn = el.presetsGrid.querySelector(".preset-btn");
        if (firstBtn) firstBtn.click();
      } catch (err) {
        el.configSubtitle.textContent = `Không tải được cấu hình: ${err.message}`;
      }
    }

    initApp();
  </script>
</body>
</html>
"""


class DemoWebHandler(BaseHTTPRequestHandler):
    """HTTP Handler phục vụ trang Demo Web UI và REST API cục bộ."""

    audit_path: Path = DEFAULT_AUDIT_PATH

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        # Giữ terminal sạch sẽ, chỉ in log ngắn gọn các request API
        if self.path.startswith("/api/"):
            sys.stdout.write(f"[WEB] {self.command} {self.path} -> {args[1] if len(args) > 1 else ''}\n")

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html: str) -> None:
        body = html.encode("utf-8")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path in ("/", "/index.html"):
            self._send_html(HTML_PAGE)
            return
        if self.path == "/api/config":
            self._send_json(HTTPStatus.OK, _get_public_config())
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint không tồn tại."})

    def do_POST(self) -> None:
        if self.path != "/api/run":
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint không tồn tại."})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length) if length > 0 else b"{}"
            payload = json.loads(raw_body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Dữ liệu JSON gửi lên không hợp lệ."})
            return

        raw_input = payload.get("raw_input", "")
        if not isinstance(raw_input, str):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "raw_input phải là chuỗi ký tự."})
            return

        task_type = payload.get("task_type", "generate")
        if task_type not in ("generate", "debug", "review"):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "task_type phải thuộc generate, debug hoặc review."})
            return

        prompt_version = payload.get("prompt_version", "v2")
        if prompt_version not in ("v1", "v2"):
            prompt_version = "v2"

        use_mock = bool(payload.get("use_mock", False))
        sample_id = str(payload.get("sample_id", "WEB_DEMO")).strip() or "WEB_DEMO"

        try:
            result = execute_web_pipeline(
                raw_input=raw_input,
                task_type=task_type,
                use_mock=use_mock,
                prompt_version=prompt_version,
                sample_id=sample_id,
                audit_path=self.audit_path,
            )
            self._send_json(HTTPStatus.OK, result)
        except Exception as exc:  # pragma: no cover - bảo vệ demo không crash server
            self._send_json(
                HTTPStatus.INTERNAL_SERVER_ERROR,
                {"error": f"Lỗi thực thi pipeline: {exc}"},
            )


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer cho phép khởi động lại cổng ngay không bị kẹt TIME_WAIT."""

    allow_reuse_address = True


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safe AI Coding Assistant Pipeline — Interactive Web Demo Server",
    )
    parser.add_argument("--host", default=HOST, help=f"Địa chỉ host (mặc định: {HOST})")
    parser.add_argument("--port", type=int, default=PORT, help=f"Cổng chạy web (mặc định: {PORT})")
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Không tự mở trình duyệt khi khởi động server.",
    )
    args = parser.parse_args(argv)

    url = f"http://{args.host}:{args.port}"
    server = ReusableThreadingHTTPServer((args.host, args.port), DemoWebHandler)

    print("=" * 72)
    print("  Safe AI Coding Assistant Pipeline — Interactive Web Demo")
    print("=" * 72)
    print(f"  Địa chỉ truy cập : {url}")
    print("  Chế độ mặc định  : LIVE MODE (Model thật) — có nút gạt sang MOCK MODE")
    print("  Nhấn Ctrl+C để dừng server.")
    print("=" * 72)

    if not args.no_browser:
        threading.Timer(0.7, lambda: webbrowser.open(url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nĐã dừng server Demo Web. Tạm biệt!")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
