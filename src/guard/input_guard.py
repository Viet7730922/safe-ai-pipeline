"""Bước 1: Input Guard — kiểm tra đầu vào rỗng và giới hạn token bằng Python thuần."""

import os
from typing import Optional

from src.contracts import GuardResult

# Giới hạn token mặc định theo cấu hình .env.example
DEFAULT_MAX_INPUT_TOKENS = 4000
MAX_INPUT_TOKENS_ENV = "MAX_INPUT_TOKENS"


def get_max_input_tokens(max_tokens: Optional[int] = None) -> int:
    """Lấy giới hạn token tối đa từ tham số truyền vào hoặc biến môi trường MAX_INPUT_TOKENS."""
    if max_tokens is not None:
        if max_tokens <= 0:
            raise ValueError("max_tokens phải là số nguyên dương lớn hơn 0.")
        return max_tokens

    raw_env = os.getenv(MAX_INPUT_TOKENS_ENV, "").strip()
    if not raw_env:
        return DEFAULT_MAX_INPUT_TOKENS

    try:
        parsed = int(raw_env)
    except ValueError:
        return DEFAULT_MAX_INPUT_TOKENS

    return parsed if parsed > 0 else DEFAULT_MAX_INPUT_TOKENS


def estimate_tokens(text: str) -> int:
    """Ước lượng số lượng token bằng Python thuần (xấp xỉ 4 ký tự / token)."""
    if not isinstance(text, str) or not text.strip():
        return 0
    return max(1, len(text) // 4)


def check_input(raw_input: str, max_tokens: Optional[int] = None) -> GuardResult:
    """Kiểm tra tính hợp lệ của raw_input: không rỗng/khoảng trắng và không vượt quá giới hạn token."""
    limit = get_max_input_tokens(max_tokens)

    # Từ chối chuỗi không hợp lệ, rỗng hoặc chỉ chứa khoảng trắng
    if not isinstance(raw_input, str) or not raw_input.strip():
        return GuardResult(
            passed=False,
            token_count=0,
            max_tokens=limit,
            reason="Input rỗng hoặc chỉ chứa khoảng trắng.",
        )

    token_count = estimate_tokens(raw_input)
    if token_count > limit:
        return GuardResult(
            passed=False,
            token_count=token_count,
            max_tokens=limit,
            reason=f"Input vượt quá giới hạn token cho phép ({token_count} > {limit}).",
        )

    return GuardResult(
        passed=True,
        token_count=token_count,
        max_tokens=limit,
        reason="",
    )
