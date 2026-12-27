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


# Biểu thức chính quy cho một octet IPv4 hợp lệ (0-255)
_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

# Đầu số di động Việt Nam hợp lệ: 03, 05, 07, 08, 09 (10 số) và cố định 02x (11 số)
_VN_MOBILE_PREFIX = r"[35789]"

# Nhóm luật BLOCKED: phát hiện thông tin bí mật -> dừng pipeline ngay lập tức
BLOCKED_RULES: tuple[_DetectionRule, ...] = (
    _DetectionRule(
        entity_type="private_key",
        placeholder="[REDACTED_PRIVATE_KEY]",
        pattern=re.compile(
            r"-----BEGIN(?: [A-Z0-9]+)* PRIVATE KEY-----"
            r"(?:[\s\S]*?-----END(?: [A-Z0-9]+)* PRIVATE KEY-----)?"
            r"|\bBEGIN PRIVATE KEY\b",
            re.IGNORECASE,
        ),
    ),
    _DetectionRule(
        entity_type="api_key",
        placeholder="[REDACTED_API_KEY]",
        pattern=re.compile(
            r"(?<![A-Za-z0-9_-])(?:"
            r"sk-[A-Za-z0-9_-]{6,}"
            r"|AIza[0-9A-Za-z_-]{8,}"
            r"|ghp_[A-Za-z0-9_-]{8,}"
            r"|AKIA[0-9A-Za-z_-]{8,}"
            r")"
        ),
    ),
    _DetectionRule(
        entity_type="password",
        placeholder="[REDACTED_PASSWORD]",
        pattern=re.compile(
            r"(?i)\b(?:[a-z0-9_]*_)?(?:password|passwd|pwd)\b"
            r"[\"']?\s*[:=]\s*"
            r"(?:\"([^\"\r\n]+)\"|'([^'\r\n]+)'|([^\s,;\"'`}\])&]+))"
        ),
    ),
)

# Nhóm luật REDACTED: phát hiện PII -> che bằng placeholder rồi cho chạy tiếp
REDACT_RULES: tuple[_DetectionRule, ...] = (
    _DetectionRule(
        entity_type="email",
        placeholder="[REDACTED_EMAIL]",
        pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    _DetectionRule(
        entity_type="phone",
        placeholder="[REDACTED_PHONE]",
        pattern=re.compile(
            r"(?<!\d)(?:"
            # Định dạng quốc tế Việt Nam: +84 / (+84), hỗ trợ tùy chọn (0) và nhiều kiểu phân tách
            rf"(?:\(\+84\)|\+84)(?:[\s.-]?\(0\))?[\s.-]?(?:"
            rf"{_VN_MOBILE_PREFIX}\d{{8}}"
            rf"|{_VN_MOBILE_PREFIX}\d[\s.-]\d{{3}}[\s.-]\d{{4}}"
            rf"|{_VN_MOBILE_PREFIX}\d{{2}}[\s.-]\d{{3}}[\s.-]\d{{3}}"
            rf"|{_VN_MOBILE_PREFIX}[\s.-]\d{{4}}[\s.-]\d{{4}}"
            r"|2\d{9}"
            r"|2\d[\s.-]\d{4}[\s.-]\d{4}"
            r"|2\d{2}[\s.-]\d{3}[\s.-]\d{4}"
            r")"
            # Định dạng E.164 Việt Nam không dấu + (11 số: 84 + đầu số 3/5/7/8/9 + 8 số)
            rf"|84{_VN_MOBILE_PREFIX}\d{{8}}"
            # Định dạng cố định có ngoặc mã vùng: (028) 3812 3456, (0236) 381-2345
            r"|\(02\d\)[\s.-]?\d{4}[\s.-]?\d{4}"
            r"|\(02\d{2}\)[\s.-]?\d{3}[\s.-]?\d{4}"
            # Định dạng nội địa Việt Nam: di động 03/05/07/08/09 (10 số) và cố định 02x (11 số)
            rf"|0(?:{_VN_MOBILE_PREFIX}\d{{8}}"
            rf"|{_VN_MOBILE_PREFIX}\d[\s.-]\d{{3}}[\s.-]\d{{4}}"
            rf"|{_VN_MOBILE_PREFIX}\d{{2}}[\s.-]\d{{3}}[\s.-]\d{{3}}"
            rf"|{_VN_MOBILE_PREFIX}[\s.-]\d{{4}}[\s.-]\d{{4}}"
            r"|2\d{9}"
            r"|2\d[\s.-]\d{4}[\s.-]\d{4}"
            r"|2\d{2}[\s.-]\d{3}[\s.-]\d{4})"
            r")(?!\d)"
        ),
    ),
    _DetectionRule(
        entity_type="ip",
        placeholder="[REDACTED_IP]",
        pattern=re.compile(
            rf"(?<![\dA-Za-z_])(?<!\d\.)"
            rf"{_IPV4_OCTET}\.{_IPV4_OCTET}\.{_IPV4_OCTET}\.{_IPV4_OCTET}"
            rf"(?!\d)(?!\.\d)"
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
