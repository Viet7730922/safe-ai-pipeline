"""Bước 2: Classifier & Redactor — phân loại (blocked -> redacted -> safe), che PII và ghi redaction log chi tiết."""

from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import logging
from pathlib import Path
import re
from typing import Any, Literal, Optional, Pattern

from src.contracts import ClassificationType, GuardResult, RedactedItem, RedactResult
from src.guard.input_guard import check_input

logger = logging.getLogger(__name__)

# Đường dẫn mặc định phục vụ xuất log/report redaction (không ghi tự động khi chưa truyền log_path)
DEFAULT_REDACTION_LOG_PATH = Path("reports/redaction_log.jsonl")
DEFAULT_REDACTION_REPORT_PATH = Path("reports/redaction_report.json")

RedactionDecisionType = Literal["block", "redact_and_continue", "allow"]

# Ánh xạ quyết định xử lý tại Bước 2 từ kết quả phân loại trong src/contracts.py
_DECISION_BY_CLASSIFICATION: dict[ClassificationType, RedactionDecisionType] = {
    "blocked": "block",
    "redacted": "redact_and_continue",
    "safe": "allow",
}


@dataclass(frozen=True)
class _DetectionRule:
    """Định nghĩa một luật phát hiện thực thể nhạy cảm."""

    entity_type: str
    placeholder: str
    pattern: Pattern[str]


# Ký tự khoảng trắng ngang (không vượt qua xuống dòng)
_HSPACE = r"[ \t\u00a0]"


def _spaced_literal(text: str) -> str:
    """Chèn khoảng trắng ngang tùy chọn giữa từng ký tự để bắt dạng cố tình tách cách."""
    return f"{_HSPACE}*".join(re.escape(ch) for ch in text)


# Từ khóa nhạy cảm cho luật BLOCKED (hỗ trợ cả dạng viết liền và cố tình chèn khoảng trắng)
_BEGIN_KW = _spaced_literal("BEGIN")
_END_KW = _spaced_literal("END")
_PRIVATE_KEY_KW = rf"{_spaced_literal('PRIVATE')}{_HSPACE}+{_spaced_literal('KEY')}"
_PASSWORD_KW = (
    rf"(?:{_spaced_literal('password')}|{_spaced_literal('passwd')}|{_spaced_literal('pwd')})"
)

# Biểu thức chính quy cho một octet IPv4 hợp lệ (0-255): dạng chuẩn và dạng tách khoảng trắng
_IPV4_STRICT_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4_SPACED_OCTET = (
    rf"(?:"
    rf"2{_HSPACE}*5{_HSPACE}*[0-5]"
    rf"|2{_HSPACE}*[0-4]{_HSPACE}*\d"
    rf"|1{_HSPACE}*\d{_HSPACE}*\d"
    rf"|[1-9]{_HSPACE}*\d"
    rf"|\d"
    rf")"
)
_IP_DOT = rf"{_HSPACE}*\.{_HSPACE}*"
# Chặn chuỗi >4 đoạn phân tách bằng dấu chấm (VD: "1 . 2 . 3 . 4 . 5" hay SĐT tách dấu chấm) nhưng vẫn cho phép "1. 192.0.2.10"
_IP_CHAIN_PREFIX_PATTERN = re.compile(rf"(?:\d\.|\d{_HSPACE}+\.{_HSPACE}*)$")

# Đầu số di động Việt Nam hợp lệ: 03, 05, 07, 08, 09 (10 số) và cố định 02x (11 số)
_VN_MOBILE_PREFIX = r"[35789]"

# Ký tự phân tách ngang cho SĐT (khoảng trắng, tab, dấu gạch ngang hoặc dấu chấm; không vượt qua xuống dòng)
_PHONE_SEP = rf"{_HSPACE}*(?:[.-]{_HSPACE}*)?"

# Dấu chấm phân tách email (chấp nhận cả dạng cố tình cách trước dấu chấm như "gmail . com" nhưng không ăn sang câu sau ". Next")
_EMAIL_DOT = rf"(?:\.|{_HSPACE}+\.{_HSPACE}*)"
_EMAIL_LOCAL_PART = (
    rf"[A-Za-z0-9](?:(?:[A-Za-z0-9_%+-]|{_EMAIL_DOT})*[A-Za-z0-9_])?"
)
_EMAIL_DOMAIN = (
    rf"(?:"
    rf"[A-Za-z0-9-]+(?:{_EMAIL_DOT}[A-Za-z0-9-]+)*{_EMAIL_DOT}[A-Za-z]{{2,}}"
    rf"|[A-Za-z0-9-]+{_HSPACE}*\.{_HSPACE}*[A-Za-z]{{2,}}"
    rf")"
)

# Nhóm luật BLOCKED: phát hiện thông tin bí mật -> dừng pipeline ngay lập tức
BLOCKED_RULES: tuple[_DetectionRule, ...] = (
    _DetectionRule(
        entity_type="private_key",
        placeholder="[REDACTED_PRIVATE_KEY]",
        pattern=re.compile(
            rf"-{{3,}}{_HSPACE}*{_BEGIN_KW}(?:{_HSPACE}+[A-Z0-9]+)*{_HSPACE}+{_PRIVATE_KEY_KW}{_HSPACE}*-{{3,}}"
            rf"(?:[\s\S]*?-{{3,}}{_HSPACE}*{_END_KW}(?:{_HSPACE}+[A-Z0-9]+)*{_HSPACE}+{_PRIVATE_KEY_KW}{_HSPACE}*-{{3,}})?"
            rf"|\b{_BEGIN_KW}{_HSPACE}+{_PRIVATE_KEY_KW}\b",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        entity_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        pattern=re.compile(
            r"(?<![\w-])(?:"
            # Dạng viết liền chuẩn (giữ đúng tọa độ biên của key)
            r"sk-[A-Za-z0-9_-]{6,}"
            r"|AIza[0-9A-Za-z_-]{8,}"
            r"|ghp_[A-Za-z0-9_-]{8,}"
            r"|AKIA[0-9A-Za-z_-]{8,}"
            # Dạng cố tình chèn khoảng trắng trong tiền tố hoặc thân key (VD: sk - mock - 123456, s k - m o c k - 1 2 3 4 5 6)
            rf"|{_spaced_literal('sk-')}(?:{_HSPACE}*[A-Za-z0-9_-]){{6,}}"
            rf"|{_spaced_literal('AIza')}(?:{_HSPACE}*[0-9A-Za-z_-]){{8,}}"
            rf"|{_spaced_literal('ghp_')}(?:{_HSPACE}*[A-Za-z0-9_-]){{8,}}"
            rf"|{_spaced_literal('AKIA')}(?:{_HSPACE}*[0-9A-Za-z_-]){{8,}}"
            r")"
        ),
    ),
    _DetectionRule(
        entity_type="password",
        placeholder="[REDACTED_PASSWORD]",
        pattern=re.compile(
            rf"(?i)(?<![A-Za-z0-9])(?:[a-z0-9_]*_)?{_PASSWORD_KW}\b"
            rf"[\"']?{_HSPACE}*[:=]{_HSPACE}*"
            rf"(?:\"([^\"\r\n]+)\"|'([^'\r\n]+)'|([^\s,;\"'`}}\])&]+))"
        ),
    ),
)

# Nhóm luật REDACTED: phát hiện PII -> che bằng placeholder rồi cho chạy tiếp
# Đặt luật IP trước SĐT để địa chỉ IPv4 đứng cạnh nhau không bao giờ bị nhận nhầm thành SĐT
REDACT_RULES: tuple[_DetectionRule, ...] = (
    _DetectionRule(
        entity_type="email",
        placeholder="[REDACTED_EMAIL]",
        pattern=re.compile(
            rf"(?<![\w._%+-])"
            rf"{_EMAIL_LOCAL_PART}"
            rf"{_HSPACE}*@{_HSPACE}*"
            rf"{_EMAIL_DOMAIN}\b"
        ),
    ),
    _DetectionRule(
        entity_type="ip",
        placeholder="[REDACTED_IP]",
        pattern=re.compile(
            rf"(?<![\dA-Za-z_])(?<!\d\.)(?:"
            # Dạng chuẩn hoặc chỉ cách quanh dấu chấm (không ăn nhầm số rời đứng sau như "192.168.1.1 25 ms")
            rf"{_IPV4_STRICT_OCTET}(?:{_IP_DOT}{_IPV4_STRICT_OCTET}){{3}}"
            # Dạng cố tình tách khoảng trắng ngay trong octet (VD: 19 2 . 1 68 . 1 . 1, 1 9 2 . 1 6 8 . 0 . 1)
            rf"|{_IPV4_SPACED_OCTET}(?:{_IP_DOT}{_IPV4_SPACED_OCTET}){{3}}"
            rf")(?!\d)(?!{_HSPACE}*\.{_HSPACE}*\d)"
        ),
    ),
    _DetectionRule(
        entity_type="phone",
        placeholder="[REDACTED_PHONE]",
        pattern=re.compile(
            r"(?<!\d)(?<!\d\.)(?:"
            # Định dạng quốc tế Việt Nam: +84 / (+84), hỗ trợ tùy chọn (0)/0 và tách cách từng chữ số
            rf"(?:\({_HSPACE}*\+{_PHONE_SEP}8{_PHONE_SEP}4{_HSPACE}*\)|\+{_PHONE_SEP}8{_PHONE_SEP}4)"
            rf"(?:{_PHONE_SEP}(?:\({_HSPACE}*0{_HSPACE}*\)|0))?{_PHONE_SEP}(?:"
            rf"{_VN_MOBILE_PREFIX}(?:{_PHONE_SEP}\d){{8}}"
            rf"|2(?:{_PHONE_SEP}\d){{9}}"
            r")"
            # Định dạng E.164 Việt Nam không dấu + (11 số: 84 + đầu số 3/5/7/8/9 + 8 số)
            rf"|8{_PHONE_SEP}4{_PHONE_SEP}{_VN_MOBILE_PREFIX}(?:{_PHONE_SEP}\d){{8}}"
            # Định dạng có ngoặc mã vùng/đầu số: (090) 123 4567, (0918) 234 567, (028) 3812 3456, (0236) 381-2345
            rf"|\({_HSPACE}*0{_PHONE_SEP}{_VN_MOBILE_PREFIX}{_PHONE_SEP}\d{_HSPACE}*\){_PHONE_SEP}(?:\d{_PHONE_SEP}){{6}}\d"
            rf"|\({_HSPACE}*0{_PHONE_SEP}{_VN_MOBILE_PREFIX}(?:{_PHONE_SEP}\d){{2}}{_HSPACE}*\){_PHONE_SEP}(?:\d{_PHONE_SEP}){{5}}\d"
            rf"|\({_HSPACE}*0{_PHONE_SEP}2{_PHONE_SEP}\d{_HSPACE}*\){_PHONE_SEP}(?:\d{_PHONE_SEP}){{7}}\d"
            rf"|\({_HSPACE}*0{_PHONE_SEP}2(?:{_PHONE_SEP}\d){{2}}{_HSPACE}*\){_PHONE_SEP}(?:\d{_PHONE_SEP}){{6}}\d"
            # Định dạng nội địa Việt Nam: di động 03/05/07/08/09 (10 số) và cố định 02x (11 số)
            rf"|0{_PHONE_SEP}(?:"
            rf"{_VN_MOBILE_PREFIX}(?:{_PHONE_SEP}\d){{8}}"
            rf"|2(?:{_PHONE_SEP}\d){{9}}"
            r")"
            r")(?!\d)(?!\.\d)"
        ),
    ),
)


def _position_from_span(text: str, start: int, end: int) -> dict[str, int]:
    """Tính tọa độ an toàn (dòng 1-indexed, vị trí ký tự start/end) — không chứa nội dung gốc."""
    return {
        "line": text.count("\n", 0, start) + 1,
        "start": start,
        "end": end,
    }


def _spans_overlap(
    start: int, end: int, claimed_spans: list[tuple[int, int]]
) -> bool:
    """Kiểm tra đoạn [start, end) có chồng lấn với các đoạn đã được luật ưu tiên hơn xử lý không."""
    return any(start < prev_end and end > prev_start for prev_start, prev_end in claimed_spans)


def _detect_blocked_items(
    text: str,
) -> tuple[list[RedactedItem], dict[str, list[dict[str, int]]]]:
    """Quét các thực thể bí mật cần chặn; chỉ thu thập số lượng và tọa độ, tuyệt đối không lưu secret."""
    items: list[RedactedItem] = []
    positions_by_entity: dict[str, list[dict[str, int]]] = {}

    for rule in BLOCKED_RULES:
        positions = [
            _position_from_span(text, match.start(), match.end())
            for match in rule.pattern.finditer(text)
        ]
        if positions:
            items.append(
                RedactedItem(
                    entity_type=rule.entity_type,
                    placeholder=rule.placeholder,
                    count=len(positions),
                )
            )
            positions_by_entity[rule.entity_type] = positions

    return items, positions_by_entity


def _redact_pii(
    text: str,
) -> tuple[str, list[RedactedItem], dict[str, list[dict[str, int]]]]:
    """Thay thế PII (email, SĐT, IPv4) bằng placeholder trong một lượt và ghi nhận tọa độ an toàn."""
    claimed_spans: list[tuple[int, int]] = []
    replacements: list[tuple[int, int, str]] = []
    items: list[RedactedItem] = []
    positions_by_entity: dict[str, list[dict[str, int]]] = {}

    for rule in REDACT_RULES:
        rule_positions: list[dict[str, int]] = []
        for match in rule.pattern.finditer(text):
            start, end = match.start(), match.end()
            # Loại bỏ đoạn cuối của chuỗi >=5 số cách bằng dấu chấm (VD: "1 . 2 . 3 . 4 . 5" hay SĐT tách dấu chấm)
            if rule.entity_type == "ip" and _IP_CHAIN_PREFIX_PATTERN.search(text[:start]):
                continue
            if _spans_overlap(start, end, claimed_spans):
                continue
            claimed_spans.append((start, end))
            replacements.append((start, end, rule.placeholder))
            rule_positions.append(_position_from_span(text, start, end))

        if rule_positions:
            items.append(
                RedactedItem(
                    entity_type=rule.entity_type,
                    placeholder=rule.placeholder,
                    count=len(rule_positions),
                )
            )
            positions_by_entity[rule.entity_type] = rule_positions

    if not replacements:
        return text, [], {}

    # Ghép văn bản sạch theo thứ tự vị trí tăng dần để giữ nguyên tọa độ gốc và tránh re-match
    replacements.sort(key=lambda item: item[0])
    chunks: list[str] = []
    cursor = 0
    for start, end, placeholder in replacements:
        chunks.append(text[cursor:start])
        chunks.append(placeholder)
        cursor = end
    chunks.append(text[cursor:])

    return "".join(chunks), items, positions_by_entity


def _format_items_summary(items: list[RedactedItem]) -> str:
    """Định dạng metadata (loại, placeholder, số lượng) phục vụ thông báo lý do an toàn."""
    if not items:
        return "none"
    return ", ".join(
        f"{item.entity_type}->{item.placeholder} (x{item.count})"
        for item in items
    )


def get_redaction_decision(
    classification: ClassificationType,
) -> RedactionDecisionType:
    """Trả về quyết định chuẩn tại Bước 2 tương ứng với classification trong src/contracts.py."""
    return _DECISION_BY_CLASSIFICATION[classification]


def build_redaction_log_entry(
    result: RedactResult,
    positions_by_entity: Optional[dict[str, list[dict[str, int]]]] = None,
) -> dict[str, Any]:
    """Tạo bản ghi redaction log chi tiết (loại, số lượng, vị trí/placeholder, quyết định).

    Tuyệt đối không bao gồm raw_input, clean_text hay nguyên văn secret/PII thật.
    """
    pos_map = positions_by_entity or {}
    detailed_items: list[dict[str, Any]] = []
    total_replacements = 0

    for item in result.redacted_items:
        total_replacements += item.count
        detailed_items.append(
            {
                "entity_type": item.entity_type,
                "placeholder": item.placeholder,
                "count": item.count,
                "positions": list(pos_map.get(item.entity_type, [])),
            }
        )

    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "sample_id": result.sample_id,
        "classification": result.classification,
        "decision": get_redaction_decision(result.classification),
        "should_stop": result.should_stop,
        "total_replacements": total_replacements,
        "items": detailed_items,
        "reason": result.reason,
    }


def append_redaction_log(
    log_entry: dict[str, Any],
    log_path: Optional[str | Path] = None,
) -> Path:
    """Ghi nối một bản ghi redaction log chi tiết (JSONL) vào file phục vụ kiểm toán an toàn."""
    target = Path(log_path) if log_path is not None else DEFAULT_REDACTION_LOG_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as file_obj:
        file_obj.write(json.dumps(log_entry, ensure_ascii=False) + "\n")
    return target


def _emit_redaction_log(
    log_entry: dict[str, Any],
    log_path: Optional[str | Path] = None,
) -> None:
    """Phát bản ghi redaction log có cấu trúc qua logging và tùy chọn ghi xuống file JSONL."""
    serialized = json.dumps(log_entry, ensure_ascii=False)
    if log_entry["classification"] == "blocked":
        logger.warning("REDACTION_LOG %s", serialized)
    else:
        logger.info("REDACTION_LOG %s", serialized)

    if log_path is not None:
        append_redaction_log(log_entry, log_path=log_path)


def classify_and_redact_with_log(
    sample_id: str,
    raw_input: str,
    guard_result: Optional[GuardResult] = None,
    max_tokens: Optional[int] = None,
    log_path: Optional[str | Path] = None,
) -> tuple[RedactResult, dict[str, Any]]:
    """Phân loại theo thứ tự ưu tiên blocked -> redacted -> safe và trả kèm redaction log chi tiết.

    - Fail Input Guard hoặc chứa bí mật (API key, mật khẩu, Private Key):
      bắt buộc trả classification="blocked", clean_text="", should_stop=True.
    - Chứa PII (email, SĐT Việt Nam, IPv4) và không có bí mật:
      che bằng placeholder, trả classification="redacted", should_stop=False.
    - Không có dữ liệu nhạy cảm:
      giữ nguyên nội dung gốc, trả classification="safe", should_stop=False.
    """
    # Bước 1: Kiểm tra Input Guard nếu caller chưa truyền kết quả vào
    effective_guard = (
        guard_result
        if guard_result is not None
        else check_input(raw_input, max_tokens=max_tokens)
    )
    if not effective_guard.passed:
        result = RedactResult(
            sample_id=sample_id,
            classification="blocked",
            clean_text="",
            should_stop=True,
            redacted_items=[],
            reason=f"Input Guard không đạt: {effective_guard.reason}",
        )
        log_entry = build_redaction_log_entry(result)
        _emit_redaction_log(log_entry, log_path=log_path)
        return result, log_entry

    # Ưu tiên 1 (blocked): Kiểm tra secret trước PII -> nếu vừa có PII vừa có Secret vẫn bắt buộc blocked
    blocked_items, blocked_positions = _detect_blocked_items(raw_input)
    if blocked_items:
        summary = _format_items_summary(blocked_items)
        result = RedactResult(
            sample_id=sample_id,
            classification="blocked",
            clean_text="",
            should_stop=True,
            redacted_items=blocked_items,
            reason=f"Phát hiện thông tin bí mật bị chặn ({summary}). Dừng pipeline ngay.",
        )
        log_entry = build_redaction_log_entry(result, blocked_positions)
        _emit_redaction_log(log_entry, log_path=log_path)
        return result, log_entry

    # Ưu tiên 2 (redacted): Che PII và cho phép tiếp tục pipeline
    clean_text, pii_items, pii_positions = _redact_pii(raw_input)
    if pii_items:
        summary = _format_items_summary(pii_items)
        result = RedactResult(
            sample_id=sample_id,
            classification="redacted",
            clean_text=clean_text,
            should_stop=False,
            redacted_items=pii_items,
            reason=f"Đã che thông tin PII ({summary}).",
        )
        log_entry = build_redaction_log_entry(result, pii_positions)
        _emit_redaction_log(log_entry, log_path=log_path)
        return result, log_entry

    # Ưu tiên 3 (safe): Không phát hiện thông tin nhạy cảm, giữ nguyên văn bản gốc
    result = RedactResult(
        sample_id=sample_id,
        classification="safe",
        clean_text=raw_input,
        should_stop=False,
        redacted_items=[],
        reason="Không phát hiện thông tin nhạy cảm.",
    )
    log_entry = build_redaction_log_entry(result)
    _emit_redaction_log(log_entry, log_path=log_path)
    return result, log_entry


def classify_and_redact(
    sample_id: str,
    raw_input: str,
    guard_result: Optional[GuardResult] = None,
    max_tokens: Optional[int] = None,
    log_path: Optional[str | Path] = None,
) -> RedactResult:
    """Điểm vào chuẩn Bước 2 cho pipeline — trả về RedactResult khớp 100% src/contracts.py."""
    result, _ = classify_and_redact_with_log(
        sample_id=sample_id,
        raw_input=raw_input,
        guard_result=guard_result,
        max_tokens=max_tokens,
        log_path=log_path,
    )
    return result


def build_redaction_report(
    results: list[RedactResult],
    log_entries: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Tổng hợp dữ liệu báo cáo redaction (chỉ chứa metadata, không chứa nội dung gốc/secret)."""
    summary = {"safe": 0, "redacted": 0, "blocked": 0}
    entity_totals: dict[str, int] = {}
    entries: list[dict[str, Any]] = []

    for idx, res in enumerate(results):
        if res.classification in summary:
            summary[res.classification] += 1

        total_replacements = 0
        for item in res.redacted_items:
            total_replacements += item.count
            entity_totals[item.entity_type] = (
                entity_totals.get(item.entity_type, 0) + item.count
            )

        log_items_by_type: dict[str, list[dict[str, int]]] = {}
        if log_entries is not None and idx < len(log_entries):
            for logged_item in log_entries[idx].get("items", []):
                log_items_by_type[logged_item["entity_type"]] = list(
                    logged_item.get("positions", [])
                )

        serialized_items: list[dict[str, Any]] = []
        for item in res.redacted_items:
            item_dict = asdict(item)
            if item.entity_type in log_items_by_type:
                item_dict["positions"] = log_items_by_type[item.entity_type]
            serialized_items.append(item_dict)

        entries.append(
            {
                "sample_id": res.sample_id,
                "classification": res.classification,
                "decision": get_redaction_decision(res.classification),
                "should_stop": res.should_stop,
                "total_replacements": total_replacements,
                "reason": res.reason,
                "redacted_items": serialized_items,
            }
        )

    return {
        "total_samples": len(results),
        "summary": summary,
        "entity_totals": entity_totals,
        "entries": entries,
    }


def save_redaction_report(
    results: list[RedactResult],
    output_path: Optional[str | Path] = None,
    log_entries: Optional[list[dict[str, Any]]] = None,
) -> Path:
    """Xuất báo cáo tổng hợp redaction ra file JSON (phục vụ reports/redaction_report.json)."""
    target = Path(output_path) if output_path is not None else DEFAULT_REDACTION_REPORT_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    report_data = build_redaction_report(results, log_entries=log_entries)
    target.write_text(
        json.dumps(report_data, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target
