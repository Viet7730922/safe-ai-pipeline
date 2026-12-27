"""Step 5. Run one model per call. The pipeline owns retries and model selection."""

import json
import os
import re
from pathlib import Path
from time import perf_counter

import requests
from dotenv import load_dotenv

from src.contracts import ModelRunResult, PromptResult

TIMEOUT = (10, 120)
OLLAMA_TIMEOUT = (10, 600)
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
OLLAMA_MAX_OUTPUT_TOKENS = 2048
ENV_PATH = Path(__file__).resolve().parents[2] / ".env"

_MOCK_CODE = """def calculate_discount(order_amount, order_date):
    if order_amount < 0:
        raise ValueError("Negative order")
    percent = 0
    if order_amount >= 10000000:
        percent = 15
    elif order_amount >= 5000000:
        percent = 10
    elif order_amount >= 1000000:
        percent = 5
    if percent and order_date in ("01/01", "30/04", "01/05", "02/09"):
        percent = min(percent + 5, 18)
    amount = int(order_amount * percent // 100)
    return {"discount_rate": percent / 100, "discount_amount": amount,
            "final_amount": order_amount - amount}
"""


def _post(url, payload, headers=None, timeout=TIMEOUT):
    response = requests.post(url, json=payload, headers=headers, timeout=timeout,
                             allow_redirects=False)
    if not 200 <= response.status_code < 300:
        raise requests.HTTPError(response=response)
    return response.json()


def _gemini(model, system, user, key):
    data = _post(
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
        {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "user", "parts": [{"text": user}]}],
            "generationConfig": {"responseMimeType": "application/json"},
        },
        {"x-goog-api-key": key},
    )
    parts = data["candidates"][0]["content"]["parts"]
    text = "".join(p["text"] for p in parts if not p.get("thought") and "text" in p)
    usage = data.get("usageMetadata") or {}
    return text, usage.get("promptTokenCount", 0), usage.get("candidatesTokenCount", 0)


def _ollama(model, system, user):
    base = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    data = _post(f"{base}/api/chat", {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "format": "json",
        "stream": False,
        "think": False,
        "options": {"temperature": 0, "num_predict": OLLAMA_MAX_OUTPUT_TOKENS},
    }, timeout=OLLAMA_TIMEOUT)
    return data["message"]["content"], data.get("prompt_eval_count", 0), data.get("eval_count", 0)


def run_model(prompt: PromptResult, model_name: str, retry_hint: str = "",
              use_mock: bool = False) -> ModelRunResult:
    """Route gemini-* to Google and other model tags to the configured Ollama server."""
    start = perf_counter()
    result = ModelRunResult(model_name, prompt.version, "", 0, is_mock=use_mock)
    try:
        if not prompt.user_prompt.strip() or not model_name.strip():
            result.error = "Empty prompt or model name"
            return result
        if use_mock:
            result.raw_output = json.dumps({
                "task": prompt.task_type, "code": _MOCK_CODE,
                "explanation": "Offline fixture for discount pipeline tests.",
                "decision": "Accept",
            })
            return result

        load_dotenv(ENV_PATH)
        system = prompt.system_prompt
        if retry_hint:
            system += "\n\nCorrection requested by validator:\n" + retry_hint
        if model_name.startswith("gemini-"):
            key = os.getenv("GEMINI_API_KEY", "").strip()
            if not key or key == "your_gemini_api_key_here":
                result.error = "Missing GEMINI_API_KEY"
                return result
            if not re.fullmatch(r"gemini-[\w.-]+", model_name):
                result.error = "Invalid Gemini model name"
                return result
            output, incoming, outgoing = _gemini(model_name, system, prompt.user_prompt, key)
        else:
            output, incoming, outgoing = _ollama(model_name, system, prompt.user_prompt)
        if not isinstance(output, str) or not output.strip():
            result.error = "Empty model response"
            return result
        result.raw_output = output
        result.input_tokens = int(incoming or 0)
        result.output_tokens = int(outgoing or 0)
    except requests.Timeout:
        result.error = "Model request timed out"
    except requests.HTTPError as exc:
        result.error = f"Model HTTP {exc.response.status_code}" if exc.response is not None else "HTTP error"
    except requests.exceptions.JSONDecodeError:
        result.error = "Invalid provider response"
    except requests.RequestException:
        result.error = "Model connection failed"
    except (AttributeError, KeyError, IndexError, TypeError, ValueError, OverflowError):
        result.error = "Invalid provider response"
    finally:
        result.latency_ms = round((perf_counter() - start) * 1000)
    return result
