from dataclasses import dataclass, field, asdict
from typing import Any, Literal, Optional


TaskType = Literal["generate", "debug", "review"]
ClassificationType = Literal["safe", "redacted", "blocked"]
JsonErrorType = Literal["none", "syntax", "missing_field", "enum", "length"]
DecisionType = Literal["Accept", "Fix", "Reject"]


@dataclass
class PipelineRequest:
    sample_id: str
    task_type: TaskType
    raw_input: str
    prompt_version: str = "v2"
    models: list[str] = field(default_factory=list)
    use_mock: bool = False


# --- Bước 1 & 2: Gia (TV1) ---
@dataclass
class GuardResult:
    passed: bool
    token_count: int
    max_tokens: int
    reason: str = ""


@dataclass
class RedactedItem:
    entity_type: str       # VD: "api_key", "email", "phone", "ip", "password"
    placeholder: str       # VD: "[REDACTED_API_KEY]"
    count: int


@dataclass
class RedactResult:
    sample_id: str
    classification: ClassificationType
    clean_text: str
    should_stop: bool      # Bắt buộc True nếu classification == "blocked"
    redacted_items: list[RedactedItem] = field(default_factory=list)
    reason: str = ""


# --- Bước 3, 4 & 5: Trí (TV2) ---
@dataclass
class PromptResult:
    template_id: str
    version: str           # VD: "v1", "v2", "v3"
    task_type: TaskType
    system_prompt: str
    user_prompt: str


@dataclass
class ModelRunResult:
    model_name: str
    prompt_version: str
    raw_output: str
    latency_ms: int
    input_tokens: int = 0
    output_tokens: int = 0
    is_mock: bool = False
    error: Optional[str] = None


# --- Bước 6 & 7: Nam (TV3) ---
@dataclass
class ValidationResult:
    valid: bool
    error_type: JsonErrorType = "none"
    error_detail: str = ""
    retry_count: int = 0
    parsed_data: Optional[dict[str, Any]] = None


@dataclass
class QAResult:
    syntax_ok: bool
    logic_ok: bool
    tests_passed: int
    tests_total: int
    decision: DecisionType
    failed_cases: list[str] = field(default_factory=list)
    notes: str = ""


# --- Bước 8: Việt (TV4) ---
@dataclass
class AttributionInfo:
    tool: str              # VD: "Safe AI Pipeline CLI"
    model: str
    prompt_version: str
    purpose: str           # VD: "generate / debug / review"
    human_written_or_edited: str = "Pending human review"


@dataclass
class AuditRecord:
    run_id: str
    timestamp: str
    sample_id: str
    task_type: TaskType
    classification: ClassificationType
    stopped_early: bool
    model_name: str
    prompt_version: str
    latency_ms: int
    validation: Optional[ValidationResult]
    qa: Optional[QAResult]
    final_decision: DecisionType
    attribution: AttributionInfo

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)