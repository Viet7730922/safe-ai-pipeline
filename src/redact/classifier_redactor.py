"""Bước 2: Classifier & Redactor — phân loại dữ liệu (blocked -> redacted -> safe) và che PII."""

from dataclasses import asdict, dataclass
import json
import logging
from pathlib import Path
import re
from typing import Any, Optional, Pattern

from src.contracts import GuardResult, RedactedItem, RedactResult
from src.guard.input_guard import check_input

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class _DetectionRule:
    """Định nghĩa một luật phát hiện thực thể nhạy cảm."""

    entity_type: str
    placeholder: str
    pattern: Pattern[str]


# Biểu thức chính quy cho một octet IPv4 hợp lệ (0-255)
_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"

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
            # SĐT quốc tế Việt Nam (+84 / (+84))
            r"(?:\(\+84\)|\+84)[\s.-]?(?:\d{9,10}|\d{2,3}[\s.-]\d{3,4}[\s.-]\d{3,4})"
            # SĐT nội địa Việt Nam (10 số di động hoặc 11 số cố định 02x)
            r"|0(?:[35789]\d{8}|2\d{9}"
            r"|[35789]\d[\s.-]\d{3}[\s.-]\d{4}"
            r"|[35789]\d{2}[\s.-]\d{3}[\s.-]\d{3}"
            r"|2\d[\s.-]\d{4}[\s.-]\d{4}"
            r"|[1-9]\d{8})"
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


def _detect_blocked_items(text: str) -> list[RedactedItem]:
    """Đếm các thực thể bí mật cần chặn; không trích xuất hay lưu nguyên văn giá trị secret."""
    items: list[RedactedItem] = []
    for rule in BLOCKED_RULES:
        count = sum(1 for _ in rule.pattern.finditer(text))
        if count > 0:
            items.append(
                RedactedItem(
                    entity_type=rule.entity_type,
                    placeholder=rule.placeholder,
                    count=count,
                )
            )
    return items


def _redact_pii(text: str) -> tuple[str, list[RedactedItem]]:
    """Thay thế các PII (email, SĐT, IPv4) bằng placeholder và trả về danh sách thống kê."""
    clean_text = text
    items: list[RedactedItem] = []
    for rule in REDACT_RULES:
        clean_text, count = rule.pattern.subn(rule.placeholder, clean_text)
        if count > 0:
            items.append(
                RedactedItem(
                    entity_type=rule.entity_type,
                    placeholder=rule.placeholder,
                    count=count,
                )
            )
    return clean_text, items


def _format_items_summary(items: list[RedactedItem]) -> str:
    """Định dạng metadata (loại, placeholder, số lượng) phục vụ log và lý do an toàn."""
    if not items:
        return "none"
    return ", ".join(
        f"{item.entity_type}->{item.placeholder} (x{item.count})"
        for item in items
    )


def _log_result(result: RedactResult) -> None:
    """Ghi log kết quả phân loại/che dữ liệu (tuyệt đối không lưu nguyên văn secret hoặc PII)."""
    summary = _format_items_summary(result.redacted_items)
    if result.classification == "blocked":
        logger.warning(
            "[%s] classification=blocked | should_stop=%s | items=%s | reason=%s",
            result.sample_id,
            result.should_stop,
            summary,
            result.reason,
        )
    elif result.classification == "redacted":
        logger.info(
            "[%s] classification=redacted | should_stop=%s | items=%s | reason=%s",
            result.sample_id,
            result.should_stop,
            summary,
            result.reason,
        )
    else:
        logger.info(
            "[%s] classification=safe | should_stop=%s | items=%s",
            result.sample_id,
            result.should_stop,
            summary,
        )


def classify_and_redact(
    sample_id: str,
    raw_input: str,
    guard_result: Optional[GuardResult] = None,
    max_tokens: Optional[int] = None,
) -> RedactResult:
    """Phân loại đầu vào theo thứ tự ưu tiên blocked -> redacted -> safe và thực hiện che PII.

    - Nếu fail Input Guard hoặc chứa bí mật (API key, mật khẩu, Private Key):
      trả classification="blocked", clean_text="", should_stop=True để dừng pipeline ngay.
    - Nếu chứa PII (email, SĐT, IPv4):
      thay bằng placeholder tương ứng, trả classification="redacted", should_stop=False.
    - Nếu sạch:
      giữ nguyên nội dung gốc, trả classification="safe", should_stop=False.
    """
    # Bước 1: Xác thực Input Guard nếu caller chưa truyền kết quả vào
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
        _log_result(result)
        return result

    # Ưu tiên 1 (blocked): Kiểm tra secret -> dừng ngay, không gửi lên LLM
    blocked_items = _detect_blocked_items(raw_input)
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
        _log_result(result)
        return result

    # Ưu tiên 2 (redacted): Che PII và cho phép tiếp tục pipeline
    clean_text, pii_items = _redact_pii(raw_input)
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
        _log_result(result)
        return result

    # Ưu tiên 3 (safe): Không phát hiện thông tin nhạy cảm, giữ nguyên văn bản gốc
    result = RedactResult(
        sample_id=sample_id,
        classification="safe",
        clean_text=raw_input,
        should_stop=False,
        redacted_items=[],
        reason="Không phát hiện thông tin nhạy cảm.",
    )
    _log_result(result)
    return result


def build_redaction_report(results: list[RedactResult]) -> dict[str, Any]:
    """Tổng hợp dữ liệu báo cáo redaction (chỉ chứa metadata, không chứa nội dung gốc/secret)."""
    summary = {"safe": 0, "redacted": 0, "blocked": 0}
    entity_totals: dict[str, int] = {}
    entries: list[dict[str, Any]] = []

    for res in results:
        if res.classification in summary:
            summary[res.classification] += 1

        for item in res.redacted_items:
            entity_totals[item.entity_type] = (
                entity_totals.get(item.entity_type, 0) + item.count
            )

        entries.append(
            {
                "sample_id": res.sample_id,
                "classification": res.classification,
                "should_stop": res.should_stop,
                "reason": res.reason,
                "redacted_items": [asdict(item) for item in res.redacted_items],
            }
        )

    return {
        "total_samples": len(results),
        "summary": summary,
        "entity_totals": entity_totals,
        "entries": entries,
    }


def save_redaction_report(
    results: list[RedactResult], output_path: str | Path
) -> Path:
    """Xuất báo cáo tổng hợp redaction ra file JSON (phục vụ reports/redaction_report.json)."""
    target = Path(output_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    report_data = build_redaction_report(results)
    target.write_text(
        json.dumps(report_data, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return target
