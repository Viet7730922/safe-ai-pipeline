import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import json
import pytest
from src.contracts import ValidationResult, QAResult
from src.validator.schema_validator import validate_response, next_action
from src.qa.discount_oracle import giam, CASES
from src.qa.qa_gate import evaluate_response, evaluate_code, qa_gate

GOOD = """def giam(t, ngay):
    if t < 0:
        raise ValueError("negative")
    if t < 1000000:
        return 0
    p = 5
    if t >= 10000000:
        p = 15
    elif t >= 5000000:
        p = 10
    if ngay in ['01/01','30/04','01/05','02/09']:
        p += 5
    return t * min(18, p) // 100
"""
DATA = dict(task="generate", code=GOOD, explanation="Giảm giá", decision="Accept")


@pytest.mark.parametrize("raw,kind", [
    ('{"id":7,}', "syntax"), ('{"a":1,"a":2}', "syntax"), ('NaN', "syntax"),
    ('{}', "missing_field"), (json.dumps(dict(DATA, task="other")), "enum"),
    (json.dumps(dict(DATA, decision="OK")), "enum"),
    (json.dumps(dict(DATA, code=" ")), "length"),
    (json.dumps(dict(DATA, explanation="a"*2001)), "length"),
    (json.dumps(dict(DATA, code="a"*12001)), "length"),
])
def test_invalid(raw, kind):
    result = validate_response(raw)
    assert isinstance(result, ValidationResult)
    assert not result.valid and result.error_type == kind
    assert result.parsed_data is None
    assert next_action(result) == "Retry"
    final = validate_response(raw, 2)
    assert next_action(final) == evaluate_response(final).decision == "Reject"


@pytest.mark.parametrize("task", ["generate", "debug", "review"])
def test_success(task):
    result = validate_response(json.dumps(dict(DATA, task=task)), 1)
    assert next_action(result) == "QA"
    qa = evaluate_response(result)
    assert isinstance(qa, QAResult)
    assert qa.syntax_ok and qa.logic_ok and qa.decision == "Accept"
    assert qa.tests_total == qa.tests_passed == len(CASES)


@pytest.mark.parametrize("amount,day,expected", CASES)
def test_oracle(amount, day, expected):
    if expected is None:
        with pytest.raises(ValueError):
            giam(amount, day)
    else:
        assert giam(amount, day) == expected


def test_wrong_cap():
    result = validate_response(json.dumps(dict(DATA, code=GOOD.replace("min(18, p)", "p"))))
    qa = evaluate_response(result)
    assert qa.syntax_ok and not qa.logic_ok and qa.decision == "Fix"
    assert qa.failed_cases == ["TC16", "TC17"]


def test_syntax():
    qa = evaluate_code("def giam(t, ngay) return 1")
    assert not qa.syntax_ok and not qa.logic_ok and qa.decision == "Fix"


def test_restricted():
    assert evaluate_code("def giam(t, ngay): return print(t)").decision == "Reject"


def test_no_retry():
    assert next_action(validate_response("{}"), 0) == "Reject"


SPEC = """import math

HOLIDAYS = {"01/01", "30/04", "01/05", "02/09"}

def calculate_discount(order_amount: float, order_date: str) -> dict:
    if order_amount < 0:
        raise ValueError("negative")
    rate = 0.0
    if order_amount >= 10_000_000:
        rate = 0.15
    elif order_amount >= 5_000_000:
        rate = 0.10
    elif order_amount >= 1_000_000:
        rate = 0.05
    if rate and order_date in HOLIDAYS:
        rate += 0.05
    rate = min(rate, 0.18)
    amount = math.floor(order_amount * rate)
    return {"discount_rate": rate, "discount_amount": amount,
            "final_amount": order_amount - amount}
"""


@pytest.mark.parametrize("bad_rate", ["0.99", "0", "False", "'0.05'", "-0.1"])
def test_wrong_rate_with_correct_amounts(bad_rate):
    code = SPEC.replace('"discount_rate": rate', f'"discount_rate": {bad_rate}')
    qa = qa_gate({"code": code}, "generate")
    assert qa.syntax_ok and not qa.logic_ok
    assert qa.decision == "Fix" and qa.failed_cases


def test_rate_at_holiday_cap():
    code = SPEC.replace('"discount_rate": rate',
                        '"discount_rate": 0.20 if rate == 0.18 else rate')
    qa = qa_gate({"code": code}, "debug")
    assert qa.decision == "Fix"
    assert qa.failed_cases == ["TC16", "TC17"]


def test_spec_format():
    qa = qa_gate({"code": SPEC}, "generate")
    assert qa.decision == "Accept", qa


def test_spec_format_wrong_cap():
    qa = qa_gate({"code": SPEC.replace("min(rate, 0.18)", "rate")}, "debug")
    assert qa.decision == "Fix"
