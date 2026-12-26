"""Bước 6. Pipeline giữ quyền gọi lại mô hình và quyết định số lần thử."""
import json
from pathlib import Path
from jsonschema import Draft202012Validator
from src.contracts import ValidationResult

PATH = Path(__file__).resolve().parents[2] / "schemas/coding_response.schema.json"
SCHEMA = json.loads(PATH.read_text(encoding="utf-8"))
Draft202012Validator.check_schema(SCHEMA)
VALIDATOR = Draft202012Validator(SCHEMA)


def _unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("Trùng tên trường")
    return dict(pairs)


def _invalid_constant(value):
    raise ValueError("Hằng số không hợp lệ")


def validate_response(raw_output: str, retry_count: int = 0) -> ValidationResult:
    """retry_count là số lần gọi lại đã thực hiện, không tính lần đầu."""
    if retry_count < 0:
        raise ValueError("retry_count phải không âm")
    try:
        data = json.loads(raw_output, object_pairs_hook=_unique,
                          parse_constant=_invalid_constant)
    except (ValueError, TypeError, RecursionError):
        return ValidationResult(False, "syntax", "JSON không hợp lệ", retry_count)
    error = next(VALIDATOR.iter_errors(data), None)
    if error is None:
        return ValidationResult(True, retry_count=retry_count, parsed_data=data)
    # Contract chưa có nhãn type/additionalProperties. Giữ tên quy tắc trong detail.
    kind = {"required": "missing_field", "enum": "enum", "minLength": "length",
            "maxLength": "length", "pattern": "length"}.get(error.validator, "syntax")
    field = next(iter(error.path), "$")
    if error.validator == "required":
        field = next(key for key in SCHEMA["required"] if key not in data)
    return ValidationResult(False, kind, f"{field}: {error.validator}", retry_count)


def next_action(result: ValidationResult, max_retries: int = 2) -> str:
    if max_retries < 0:
        raise ValueError("max_retries phải không âm")
    if result.valid:
        return "QA"
    return "Retry" if result.retry_count < max_retries else "Reject"
