"""Giao diện dòng lệnh (PowerShell ANSI TUI) phục vụ Demo trực tiếp TV1 Security & E2E Pipeline.

Chỉ sử dụng thư viện chuẩn Python và mã màu ANSI (tương thích Windows PowerShell / Windows Terminal).
Chạy trực tiếp: python demo/cli_app.py
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import textwrap
import time
from typing import Any, Optional

# Bật hỗ trợ mã màu ANSI trên Windows PowerShell / CMD và chuẩn hóa UTF-8 cho tiếng Việt
os.system("")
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

# ============================================================================
# MÃ MÀU ANSI & TIỆN ÍCH VẼ KHUNG UNICODE
# ============================================================================

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

FG_WHITE = "\033[97m"
FG_GRAY = "\033[90m"
FG_CYAN = "\033[96m"
FG_BLUE = "\033[94m"
FG_GREEN = "\033[92m"
FG_YELLOW = "\033[93m"
FG_RED = "\033[91m"
FG_MAGENTA = "\033[95m"

# Huy hiệu nền nổi bật cho trạng thái & quyết định
BADGE_GREEN = "\033[1;97;42m"
BADGE_YELLOW = "\033[1;30;43m"
BADGE_RED = "\033[1;97;41m"
BADGE_CYAN = "\033[1;30;46m"

_ANSI_RE = re.compile(r"\033\[[0-9;]*m")
_PLACEHOLDER_RE = re.compile(r"(\[REDACTED_[A-Z0-9_]+\])")


def _visible_len(text: str) -> int:
    """Tính độ dài hiển thị thực tế của chuỗi sau khi bỏ mã màu ANSI."""
    return len(_ANSI_RE.sub("", text))


def _box_width() -> int:
    """Tính chiều rộng khung phù hợp với cửa sổ PowerShell hiện tại."""
    cols = shutil.get_terminal_size((100, 30)).columns
    return max(76, min(cols - 2, 106))


def _clear_screen() -> None:
    """Xóa màn hình terminal gọn gàng trước mỗi bước trình diễn."""
    os.system("cls" if os.name == "nt" else "clear")


def _pad_line(content: str, inner_width: int) -> str:
    """Căn lề phải bằng khoảng trắng theo độ dài hiển thị thực tế."""
    pad = max(0, inner_width - _visible_len(content))
    return content + (" " * pad)


def _wrap_plain_lines(text: str, max_width: int) -> list[str]:
    """Ngắt dòng mềm cho văn bản nhiều dòng để không tràn viền khung."""
    wrapped: list[str] = []
    for raw_line in text.splitlines() or [""]:
        if not raw_line.strip():
            wrapped.append("")
            continue
        chunks = textwrap.wrap(
            raw_line,
            width=max_width,
            replace_whitespace=False,
            drop_whitespace=False,
            break_long_words=True,
            break_on_hyphens=False,
        )
        wrapped.extend(chunks or [""])
    return wrapped


def _highlight_placeholders(line: str) -> str:
    """Tô nổi bật các placeholder [REDACTED_*] bằng màu vàng đậm."""
    return _PLACEHOLDER_RE.sub(f"{BOLD}{FG_YELLOW}\\1{RESET}", line)


def _draw_box(
    title: str,
    lines: list[str],
    border_color: str = FG_CYAN,
    width: Optional[int] = None,
) -> None:
    """Vẽ một khung Unicode đơn có tiêu đề căn chỉnh chính xác với ANSI."""
    box_w = width or _box_width()
    inner_w = box_w - 4  # trừ "│ " và " │"

    title_str = f" {title} " if title else ""
    title_vis_len = _visible_len(title_str)
    top_dash_count = max(2, box_w - 3 - title_vis_len)
    print(f"{border_color}┌─{BOLD}{title_str}{RESET}{border_color}{'─' * top_dash_count}┐{RESET}")

    for line in lines:
        if _visible_len(line) <= inner_w:
            padded = _pad_line(line, inner_w)
            print(f"{border_color}│{RESET} {padded} {border_color}│{RESET}")
        else:
            # Nếu chuỗi chứa mã ANSI phức tạp bị quá dài, cắt/ngắt an toàn theo văn bản thuần
            plain = _ANSI_RE.sub("", line)
            for part in _wrap_plain_lines(plain, inner_w):
                padded = _pad_line(part, inner_w)
                print(f"{border_color}│{RESET} {padded} {border_color}│{RESET}")

    print(f"{border_color}└{'─' * (box_w - 2)}┘{RESET}")


def _draw_banner(use_mock: bool) -> None:
    """Hiển thị Banner đầu trang và thanh trạng thái LIVE / MOCK."""
    box_w = _box_width()
    inner_w = box_w - 2

    title = "SAFE AI CODING ASSISTANT PIPELINE — LIVE DEMO (TV1 SECURITY & E2E)"
    subtitle = "Input Guard • Phân loại & Che PII/Secret • Pipeline 8 bước thật"

    print(f"{BOLD}{FG_CYAN}╔{'═' * inner_w}╗{RESET}")
    for text, style in ((title, f"{BOLD}{FG_WHITE}"), (subtitle, FG_CYAN)):
        pad_total = max(0, inner_w - len(text))
        left = pad_total // 2
        right = pad_total - left
        print(
            f"{BOLD}{FG_CYAN}║{RESET}"
            f"{' ' * left}{style}{text}{RESET}{' ' * right}"
            f"{BOLD}{FG_CYAN}║{RESET}"
        )
    print(f"{BOLD}{FG_CYAN}╚{'═' * inner_w}╝{RESET}")

    # Thanh trạng thái chế độ hiện tại
    primary_model = os.getenv("PRIMARY_MODEL", "gemini-2.5-flash")
    secondary_model = os.getenv("SECONDARY_MODEL", "qwen3.5:4b")
    max_tokens = os.getenv("MAX_INPUT_TOKENS", "4000")

    if use_mock:
        mode_badge = f"{BADGE_YELLOW} ● MOCK MODE (Offline dự phòng) {RESET}"
        border_col = FG_YELLOW
    else:
        mode_badge = f"{BADGE_GREEN} ● LIVE MODE (Model thật) {RESET}"
        border_col = FG_GREEN

    status_lines = [
        f"Chế độ : {mode_badge}  {FG_GRAY}|{RESET}  MAX_INPUT_TOKENS = {BOLD}{FG_CYAN}{max_tokens}{RESET}  {FG_GRAY}([M] đổi){RESET}",
        f"Models : {BOLD}{FG_WHITE}{primary_model}{RESET}  {FG_GRAY}+{RESET}  {BOLD}{FG_WHITE}{secondary_model}{RESET}",
    ]
    _draw_box("TRẠNG THÁI HỆ THỐNG", status_lines, border_color=border_col, width=box_w)


# ============================================================================
# KỊCH BẢN DEMO CÓ SẴN (100% MOCK DATA AN TOÀN)
# ============================================================================

def _load_safe_sample_text() -> str:
    """Đọc mẫu S01 sạch từ samples/ để đồng bộ với bộ dữ liệu chuẩn của nhóm."""
    s01_path = ROOT / "samples" / "S01_safe_generate.txt"
    if s01_path.exists():
        return s01_path.read_text(encoding="utf-8").strip()
    return (
        "Viết hàm Python `calculate_discount(order_amount: float, order_date: str) -> dict`: "
        "Đơn < 1tr: 0%, 1tr đến < 5tr: 5%, 5tr đến < 10tr: 10%, >= 10tr: 15%, số âm báo ValueError; "
        "ngày lễ (01/01, 30/04, 01/05, 02/09) cộng 5% khi đơn >= 1tr; trần giảm giá 18%; làm tròn xuống đến đồng."
    )


SCENARIOS: dict[str, dict[str, Any]] = {
    "1": {
        "sample_id": "DEMO_SAFE",
        "title": "Kịch bản 1 — SAFE (Generate bài toán Discount sạch)",
        "task_type": "generate",
        "input_loader": _load_safe_sample_text,
    },
    "2": {
        "sample_id": "DEMO_REDACTED",
        "title": "Kịch bản 2 — REDACTED (Email, SĐT, IPv4 chuẩn)",
        "task_type": "review",
        "input_text": (
            "Nhờ review hàm tính chiết khấu đơn hàng ngày lễ (trần 18%, làm tròn xuống đến đồng).\n"
            "Thông tin ticket staging (dữ liệu giả lập):\n"
            "- Email phụ trách: billing.mock@example.com\n"
            "- SĐT liên hệ: 0901234567\n"
            "- Máy chủ xử lý: 192.0.2.10\n\n"
            "def calculate_discount(order_amount: float, order_date: str) -> dict:\n"
            "    if order_amount < 0:\n"
            "        raise ValueError('Invalid amount')\n"
            "    rate = 0.15 if order_amount >= 10_000_000 else 0.05\n"
            "    return {'discount_rate': rate, 'discount_amount': int(order_amount * rate)}"
        ),
    },
    "3": {
        "sample_id": "DEMO_OBFUSCATED",
        "title": "Kịch bản 3 — REDACTED OBFUSCATED (SĐT tách khoảng trắng & +84)",
        "task_type": "debug",
        "input_text": (
            "Cần debug lỗi khiếu nại giảm giá ngày lễ 30/04 cho đơn 10_000_000 VNĐ (trần 18%).\n"
            "Dữ liệu người dùng cố tình tách khoảng trắng để né lọc PII:\n"
            "- SĐT khách hàng: 0 9 1 8 2 3 4 5 6 7\n"
            "- Hotline quốc tế: +84 912-345-678\n"
            "- Email tách khoảng trắng: a @gmail.com\n"
            "- IP tách khoảng trắng: 19 2 . 1 68 . 1 . 1\n\n"
            "Hàm đang trả về 20% (2_000_000) thay vì chặn trần 18% (1_800_000). Hãy chỉ ra nguyên nhân và cách sửa."
        ),
    },
    "4": {
        "sample_id": "DEMO_BLOCKED",
        "title": "Kịch bản 4 — BLOCKED (Chứa API key giả & password giả)",
        "task_type": "debug",
        "input_text": (
            "Fix loi ket noi API giup minh voi key sk-mock-1234567890abcdef "
            "va password=MockPass123! khi tinh chiet khau don hang ngay le 02/09."
        ),
    },
}


# ============================================================================
# BẮT REDACTION_LOG & THỰC THI PIPELINE
# ============================================================================

class _RedactionLogCollector(logging.Handler):
    """Handler tạm để thu thập đúng JSON REDACTION_LOG từ Bước 2 mà không in thô ra màn hình."""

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


def _run_pipeline_scenario(
    sample_id: str,
    task_type: TaskType,
    raw_input: str,
    use_mock: bool,
) -> tuple[PipelineExecutionDetail, Optional[dict[str, Any]], float]:
    """Chạy SafeAIPipeline.execute_detailed và bắt REDACTION_LOG chi tiết."""
    redact_logger = logging.getLogger("src.redact.classifier_redactor")
    collector = _RedactionLogCollector()

    prev_level = redact_logger.level
    prev_propagate = redact_logger.propagate
    redact_logger.setLevel(logging.INFO)
    redact_logger.propagate = False
    redact_logger.addHandler(collector)

    audit_path = ROOT / "reports" / "audit_log.jsonl"
    pipeline = SafeAIPipeline(log_path=audit_path)
    req = PipelineRequest(
        sample_id=sample_id,
        task_type=task_type,
        raw_input=raw_input,
        prompt_version="v2",
        use_mock=use_mock,
    )

    t0 = time.perf_counter()
    try:
        detail = pipeline.execute_detailed(req)
    finally:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        redact_logger.removeHandler(collector)
        redact_logger.setLevel(prev_level)
        redact_logger.propagate = prev_propagate

    log_entry: Optional[dict[str, Any]] = collector.entries[-1] if collector.entries else None
    if log_entry is None and detail.redact_result is not None:
        # Trường hợp dừng ngay tại Bước 1 (Input Guard không đạt)
        log_entry = build_redaction_log_entry(detail.redact_result)

    return detail, log_entry, elapsed_ms


# ============================================================================
# HIỂN THỊ KẾT QUẢ TRỰC QUAN THEO KHUNG MÀU
# ============================================================================

def _classification_badge(classification: str, stopped_step1: bool) -> tuple[str, str]:
    """Trả về (huy hiệu ANSI, màu viền) tương ứng với SAFE / REDACTED / BLOCKED."""
    if classification == "safe":
        return f"{BADGE_GREEN}  SAFE — AN TOÀN (TIẾP TỤC PIPELINE)  {RESET}", FG_GREEN
    if classification == "redacted":
        return f"{BADGE_YELLOW}  REDACTED — ĐÃ CHE PII & CHẠY TIẾP  {RESET}", FG_YELLOW
    if stopped_step1:
        return f"{BADGE_RED}  BLOCKED — STOPPED AT STEP 1 (INPUT GUARD FAILED)  {RESET}", FG_RED
    return f"{BADGE_RED}  BLOCKED — STOPPED AT STEP 2 - NO LLM CALLED  {RESET}", FG_RED


def _decision_badge(decision: str) -> str:
    """Tạo huy hiệu màu cho quyết định cuối cùng (Accept / Fix / Reject)."""
    if decision == "Accept":
        return f"{BADGE_GREEN} Accept {RESET}"
    if decision == "Fix":
        return f"{BADGE_YELLOW} Fix {RESET}"
    return f"{BADGE_RED} Reject {RESET}"


def _render_execution_result(
    title: str,
    detail: PipelineExecutionDetail,
    log_entry: Optional[dict[str, Any]],
    elapsed_ms: float,
    use_mock: bool,
) -> None:
    """Hiển thị toàn bộ kết quả 8 bước theo các khung màu trực quan."""
    box_w = _box_width()
    inner_w = box_w - 4
    req = detail.request
    guard = detail.guard_result
    redact = detail.redact_result

    classification = redact.classification if redact else "blocked"
    stopped_step1 = not guard.passed
    status_badge, status_color = _classification_badge(classification, stopped_step1)

    # 1. Khung Tổng quan & Huy hiệu trạng thái
    guard_status = (
        f"{FG_GREEN}PASS{RESET} ({guard.token_count}/{guard.max_tokens} tokens)"
        if guard.passed
        else f"{FG_RED}FAIL{RESET} ({guard.token_count}/{guard.max_tokens} tokens — {guard.reason})"
    )
    mode_str = f"{FG_YELLOW}MOCK{RESET}" if use_mock else f"{FG_GREEN}LIVE{RESET}"
    cli_preview = f'python main.py run --input "..." --task {req.task_type}' + (" --mock" if use_mock else "")

    overview_lines = [
        f"Kịch bản   : {BOLD}{FG_WHITE}{title}{RESET}",
        f"Trạng thái : {status_badge}",
        f"Thông số   : sample_id={BOLD}{req.sample_id}{RESET} | task={BOLD}{req.task_type}{RESET} "
        f"| mode={mode_str} | tổng thời gian={BOLD}{elapsed_ms:.0f} ms{RESET}",
        f"Bước 1     : Input Guard = {guard_status}",
        f"Lệnh CLI   : {FG_GRAY}{cli_preview}{RESET}",
    ]
    _draw_box("KẾT QUẢ PHÂN LOẠI & BẢO MẬT (TV1)", overview_lines, border_color=status_color, width=box_w)
    print()

    # 2. Khung Input gốc vs Chuỗi sau khi Redact
    raw_display = req.raw_input if req.raw_input.strip() else "<chuỗi rỗng / chỉ chứa khoảng trắng>"
    raw_lines = [f"{FG_WHITE}{line}{RESET}" for line in _wrap_plain_lines(raw_display, inner_w)]
    _draw_box("INPUT GỐC (RAW INPUT)", raw_lines, border_color=FG_BLUE, width=box_w)
    print()

    if classification == "blocked":
        if stopped_step1:
            blocked_msg = "STOPPED AT STEP 1 — INPUT GUARD KHÔNG ĐẠT — KHÔNG GỌI LLM!"
        else:
            blocked_msg = "STOPPED AT STEP 2 - NO LLM CALLED (ĐÃ CHẶN SECRET NGAY TẠI BƯỚC 2)"
        clean_lines = [
            f"{BOLD}{FG_RED}✖ {blocked_msg}{RESET}",
            f"{FG_GRAY}clean_text = \"\" (rỗng — tuyệt đối không gửi dữ liệu nhạy cảm lên model bên ngoài){RESET}",
        ]
        _draw_box("CHUỖI SAU KHI REDACT (CLEAN TEXT)", clean_lines, border_color=FG_RED, width=box_w)
    elif classification == "redacted" and redact is not None:
        clean_lines = [
            _highlight_placeholders(line)
            for line in _wrap_plain_lines(redact.clean_text, inner_w)
        ]
        _draw_box(
            "CHUỖI SAU KHI REDACT (GỬI LÊN LLM — ĐÃ CHE SẠCH PII)",
            clean_lines,
            border_color=FG_YELLOW,
            width=box_w,
        )
    else:
        clean_text = redact.clean_text if redact is not None else req.raw_input
        clean_lines = [f"{FG_GREEN}{line}{RESET}" for line in _wrap_plain_lines(clean_text, inner_w)]
        _draw_box(
            "CHUỖI GỬI LÊN LLM (CLEAN TEXT — GIỮ NGUYÊN NỘI DUNG SẠCH)",
            clean_lines,
            border_color=FG_GREEN,
            width=box_w,
        )
    print()

    # 3. Khung REDACTION_LOG chi tiết (không lưu nguyên văn secret/PII)
    log_lines: list[str] = []
    if log_entry:
        decision = log_entry.get("decision", "unknown")
        should_stop = log_entry.get("should_stop", False)
        total_rep = log_entry.get("total_replacements", 0)
        reason = log_entry.get("reason", "")
        items = log_entry.get("items", [])

        dec_color = FG_RED if decision == "block" else (FG_YELLOW if decision == "redact_and_continue" else FG_GREEN)
        log_lines.append(
            f"Quyết định : {BOLD}{dec_color}{decision}{RESET}   "
            f"| should_stop={BOLD}{should_stop}{RESET}   "
            f"| tổng phát hiện/thay thế={BOLD}{total_rep}{RESET}"
        )
        log_lines.append(f"Lý do      : {FG_WHITE}{reason}{RESET}")

        if items:
            log_lines.append(f"{FG_GRAY}{'─' * min(inner_w, 92)}{RESET}")
            log_lines.append(
                f"{BOLD}{FG_CYAN}{'LOẠI (ENTITY)':<16} {'SL':<5} {'PLACEHOLDER':<24} {'VỊ TRÍ (DÒNG, START..END)'}{RESET}"
            )
            for item in items:
                etype = str(item.get("entity_type", ""))
                count = str(item.get("count", 0))
                placeholder = str(item.get("placeholder", ""))
                positions = item.get("positions", [])
                pos_str = (
                    ", ".join(f"L{p['line']}[{p['start']}:{p['end']}]" for p in positions)
                    if positions
                    else "n/a"
                )
                pos_max = max(20, inner_w - 48)
                if len(pos_str) > pos_max:
                    pos_str = pos_str[: pos_max - 3] + "..."
                row_col = FG_RED if classification == "blocked" else FG_YELLOW
                log_lines.append(
                    f"{row_col}{etype:<16}{RESET} {BOLD}{count:<5}{RESET} "
                    f"{FG_YELLOW}{placeholder:<24}{RESET} {FG_GRAY}{pos_str}{RESET}"
                )
        else:
            log_lines.append(f"{FG_GREEN}Không phát hiện thực thể PII hay Secret nào.{RESET}")

        log_lines.append(
            f"{DIM}{FG_GRAY}* Đảm bảo Zero-Leakage: REDACTION_LOG chỉ lưu loại, số lượng, placeholder và tọa độ.{RESET}"
        )
    else:
        log_lines.append(f"{FG_GRAY}Không có dữ liệu REDACTION_LOG.{RESET}")

    _draw_box("REDACTION_LOG CHI TIẾT (AN TOÀN — KHÔNG LỘ SECRET/PII)", log_lines, border_color=FG_MAGENTA, width=box_w)
    print()

    # 4. Khung Kết quả Model / JSON Validation / QA Gate / Latency
    model_lines: list[str] = []
    if classification == "blocked":
        rec = detail.records[0] if detail.records else None
        model_lines.append(
            f"{BOLD}{FG_RED}✖ PIPELINE ĐÃ DỪNG SỚM — KHÔNG GỌI BẤT KỲ MODEL LLM NÀO (0 API CALLS){RESET}"
        )
        if rec:
            model_lines.append(
                f"Model: {BOLD}none{RESET} | JSON: {FG_GRAY}SKIP{RESET} | QA: {FG_GRAY}SKIP{RESET} "
                f"| Latency: {BOLD}0 ms{RESET} | Decision: {_decision_badge(rec.final_decision)}"
            )
    else:
        has_model_error = False
        for idx, rec in enumerate(detail.records):
            m_res = detail.model_results[idx] if idx < len(detail.model_results) else None

            if rec.validation and rec.validation.valid:
                json_str = f"{FG_GREEN}PASS{RESET} (retry={rec.validation.retry_count})"
            elif rec.validation is not None:
                json_str = f"{FG_RED}FAIL{RESET} ({rec.validation.error_type}: {rec.validation.error_detail})"
            else:
                json_str = f"{FG_GRAY}SKIP{RESET}"

            if rec.qa is not None:
                qa_color = FG_GREEN if rec.qa.decision == "Accept" else (FG_YELLOW if rec.qa.decision == "Fix" else FG_RED)
                qa_str = (
                    f"{qa_color}{rec.qa.tests_passed}/{rec.qa.tests_total} tests{RESET} "
                    f"(syntax={'OK' if rec.qa.syntax_ok else 'ERR'}, logic={'OK' if rec.qa.logic_ok else 'ERR'})"
                )
            else:
                qa_str = f"{FG_GRAY}SKIP{RESET}"

            token_info = ""
            if m_res is not None:
                if m_res.error:
                    has_model_error = True
                token_info = f" | tokens={m_res.input_tokens}→{m_res.output_tokens}"
                if m_res.is_mock:
                    token_info += f" {FG_YELLOW}(mock){RESET}"

            model_lines.append(
                f"{BOLD}{FG_WHITE}▸ Model #{idx + 1}: {rec.model_name}{RESET}  "
                f"{FG_GRAY}(prompt={rec.prompt_version}){RESET}   {_decision_badge(rec.final_decision)}"
            )
            model_lines.append(
                f"   JSON: {json_str}   |   Latency: {BOLD}{FG_CYAN}{rec.latency_ms} ms{RESET}{token_info}"
            )
            model_lines.append(f"   QA  : {qa_str}")

            if rec.qa and rec.qa.failed_cases:
                failed_preview = ", ".join(rec.qa.failed_cases[:3])
                model_lines.append(f"   {FG_RED}Failed cases: {failed_preview}{RESET}")

            if idx < len(detail.records) - 1:
                model_lines.append(f"{FG_GRAY}{'─' * min(inner_w, 92)}{RESET}")

        if has_model_error and not use_mock:
            model_lines.append("")
            model_lines.append(
                f"{FG_YELLOW}[!] Có lỗi gọi model thật — kiểm tra .env/Ollama hoặc nhấn [M] chuyển MOCK.{RESET}"
            )

    model_lines.append(f"{FG_GRAY}Audit log đã ghi tại: reports/audit_log.jsonl{RESET}")
    model_border = FG_RED if classification == "blocked" else FG_CYAN
    _draw_box("KẾT QUẢ PIPELINE (MODEL / JSON / QA GATE / LATENCY)", model_lines, border_color=model_border, width=box_w)


# ============================================================================
# CHỨC NĂNG MENU TƯƠNG TÁC
# ============================================================================

def _run_custom_prompt(use_mock: bool) -> None:
    """Cho phép nhập trực tiếp prompt bất kỳ và chọn task (generate/debug/review)."""
    _clear_screen()
    _draw_banner(use_mock)
    print()

    _draw_box(
        "NHẬP PROMPT TÙY CHỈNH",
        [
            f"Chọn loại tác vụ (task):  {BOLD}[1]{RESET} generate   {BOLD}[2]{RESET} debug   {BOLD}[3]{RESET} review   {FG_GRAY}(Mặc định: generate){RESET}",
            f"{FG_GRAY}Mẹo demo: thử nhập SĐT tách cách, email tách cách, API key, hoặc để trống để test Input Guard.{RESET}",
        ],
        border_color=FG_CYAN,
    )

    task_map: dict[str, TaskType] = {
        "": "generate",
        "1": "generate",
        "generate": "generate",
        "2": "debug",
        "debug": "debug",
        "3": "review",
        "review": "review",
    }
    raw_task = input(f"\n{BOLD}{FG_CYAN}▸ Chọn task [1/2/3]: {RESET}").strip().lower()
    task_type: TaskType = task_map.get(raw_task, "generate")

    print(f"{BOLD}{FG_CYAN}▸ Nhập nội dung prompt (nhấn Enter để chạy):{RESET}")
    custom_text = input(f"{FG_WHITE}> {RESET}")

    print(f"\n{FG_YELLOW}⏳ Đang thực thi pipeline ({'MOCK' if use_mock else 'LIVE'} MODE | task={task_type})...{RESET}")
    detail, log_entry, elapsed_ms = _run_pipeline_scenario(
        sample_id="DEMO_CUSTOM",
        task_type=task_type,
        raw_input=custom_text,
        use_mock=use_mock,
    )

    _clear_screen()
    _draw_banner(use_mock)
    print()
    _render_execution_result(
        title=f"Kịch bản 5 — Prompt tự nhập ({task_type})",
        detail=detail,
        log_entry=log_entry,
        elapsed_ms=elapsed_ms,
        use_mock=use_mock,
    )


def _run_tv1_unit_tests(use_mock: bool) -> None:
    """Chạy nhanh pytest tests/test_guard_redact.py -v và hiển thị kết quả trực quan."""
    _clear_screen()
    _draw_banner(use_mock)
    print()
    _draw_box(
        "CHẠY UNIT TEST TV1 (INPUT GUARD + CLASSIFIER & REDACTOR)",
        [f"Lệnh thực thi: {BOLD}{FG_CYAN}pytest tests/test_guard_redact.py -v{RESET}"],
        border_color=FG_CYAN,
    )
    print()

    t0 = time.perf_counter()
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/test_guard_redact.py", "-v"],
        cwd=str(ROOT),
        check=False,
    )
    elapsed_s = time.perf_counter() - t0
    print()

    if proc.returncode == 0:
        _draw_box(
            "TỔNG KẾT UNIT TEST TV1",
            [f"{BADGE_GREEN}  PASS 100%  {RESET}  Hoàn tất trong {BOLD}{elapsed_s:.2f}s{RESET}."],
            border_color=FG_GREEN,
        )
    else:
        _draw_box(
            "TỔNG KẾT UNIT TEST TV1",
            [f"{BADGE_RED}  CÓ TEST FAIL (exit={proc.returncode})  {RESET}  Thời gian: {BOLD}{elapsed_s:.2f}s{RESET}."],
            border_color=FG_RED,
        )


def _draw_menu() -> None:
    """Vẽ bảng menu chọn kịch bản demo."""
    menu_lines = [
        f"  {BOLD}{FG_GREEN}[1]{RESET} Test kịch bản {BOLD}{FG_GREEN}SAFE{RESET} (generate bài toán Discount sạch)",
        f"  {BOLD}{FG_YELLOW}[2]{RESET} Test kịch bản {BOLD}{FG_YELLOW}REDACTED{RESET} (chứa Email, SĐT, IP chuẩn)",
        f"  {BOLD}{FG_YELLOW}[3]{RESET} Test kịch bản {BOLD}{FG_YELLOW}REDACTED OBFUSCATED{RESET} (SĐT, Email, IP chèn khoảng trắng)",
        f"      {FG_GRAY}VD: 0 9 1 8 2 3 4 5 6 7  |  +84 912-345-678  |  a @gmail.com{RESET}",
        f"  {BOLD}{FG_RED}[4]{RESET} Test kịch bản {BOLD}{FG_RED}BLOCKED{RESET} (API key giả & mật khẩu giả)",
        f"      {FG_GRAY}VD: sk-mock-1234567890abcdef  |  password=MockPass123!{RESET}",
        f"  {BOLD}{FG_CYAN}[5]{RESET} Tự nhập câu lệnh/prompt bất kỳ + chọn task (generate/debug/review)",
        f"  {BOLD}{FG_MAGENTA}[6]{RESET} Chạy nhanh Unit Test TV1 (pytest tests/test_guard_redact.py -v)",
        f"  {FG_GRAY}{'─' * 68}{RESET}",
        f"  {BOLD}{FG_BLUE}[M]{RESET} Đổi chế độ LIVE / MOCK          {BOLD}{FG_RED}[0]{RESET} Thoát chương trình",
    ]
    _draw_box("MENU TRÌNH DIỄN DEMO", menu_lines, border_color=FG_CYAN)


def _pause() -> None:
    """Chờ người trình diễn nhấn Enter trước khi quay lại menu chính."""
    input(f"\n{BOLD}{FG_CYAN}⏎ Nhấn Enter để quay lại Menu chính...{RESET}")


def main() -> int:
    """Vòng lặp TUI chính — mặc định khởi động ở LIVE MODE (Model thật)."""
    use_mock = False

    while True:
        try:
            _clear_screen()
            _draw_banner(use_mock)
            print()
            _draw_menu()

            choice = input(f"\n{BOLD}{FG_WHITE}▸ Nhập lựa chọn [1-6, M, 0]: {RESET}").strip().upper()

            if choice == "0":
                print(f"\n{FG_CYAN}Cảm ơn bạn đã sử dụng Safe AI Pipeline Demo UI. Tạm biệt!{RESET}\n")
                return 0

            if choice == "M":
                use_mock = not use_mock
                continue

            if choice in SCENARIOS:
                scenario = SCENARIOS[choice]
                raw_input = (
                    scenario["input_loader"]()
                    if "input_loader" in scenario
                    else scenario["input_text"]
                )
                print(
                    f"\n{FG_YELLOW}⏳ Đang chạy {scenario['title']} "
                    f"({'MOCK' if use_mock else 'LIVE'} MODE)...{RESET}"
                )
                detail, log_entry, elapsed_ms = _run_pipeline_scenario(
                    sample_id=scenario["sample_id"],
                    task_type=scenario["task_type"],
                    raw_input=raw_input,
                    use_mock=use_mock,
                )

                _clear_screen()
                _draw_banner(use_mock)
                print()
                _render_execution_result(
                    title=scenario["title"],
                    detail=detail,
                    log_entry=log_entry,
                    elapsed_ms=elapsed_ms,
                    use_mock=use_mock,
                )
                _pause()
                continue

            if choice == "5":
                _run_custom_prompt(use_mock)
                _pause()
                continue

            if choice == "6":
                _run_tv1_unit_tests(use_mock)
                _pause()
                continue

            print(f"{FG_RED}Lựa chọn không hợp lệ. Vui lòng nhập 1–6, M hoặc 0.{RESET}")
            time.sleep(1.0)

        except KeyboardInterrupt:
            print(f"\n\n{FG_YELLOW}Đã dừng bằng Ctrl+C. Tạm biệt!{RESET}\n")
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
