[CmdletBinding()]
param([switch]$Live, [switch]$SkipSync)

$ErrorActionPreference = 'Stop'
$Repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Python = Join-Path $Repo '.venv\Scripts\python.exe'
$PreviousPluginSetting = $env:PYTEST_DISABLE_PLUGIN_AUTOLOAD

function Invoke-Tv2Python {
    param([string[]]$Arguments)
    & $Python @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Python command failed (exit $LASTEXITCODE). Review the output above."
    }
}

Push-Location $Repo
try {
    $branch = & git branch --show-current
    if ($LASTEXITCODE -ne 0 -or $branch -ne 'feat/tv2-prompt-runner') {
        throw 'Run this script from the TV2 feature branch.'
    }
    if (-not $SkipSync) {
        Write-Host '=== Synchronize origin/main ==='
        & git fetch origin
        if ($LASTEXITCODE -ne 0) {
            throw 'Fetch failed. If already synchronized, rerun with -SkipSync.'
        }
        & git merge origin/main
        if ($LASTEXITCODE -ne 0) {
            throw 'Merge needs attention. Local files have not been reset or cleaned.'
        }
    }
    if (-not (Test-Path -LiteralPath $Python)) {
        throw 'Missing .venv Python. Set up the project virtual environment first.'
    }
    if (-not (Test-Path -LiteralPath '.env')) {
        Copy-Item -LiteralPath '.env.example' -Destination '.env'
    }

    Invoke-Tv2Python -Arguments @('--version')
    $env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = '1'
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss-fff'
    $runDir = Join-Path $Repo ".pytest_cache\tv2-phase2-$stamp"
    New-Item -ItemType Directory -Path $runDir | Out-Null

    Write-Host '=== TV2 unit tests ==='
    Invoke-Tv2Python -Arguments @('-m', 'pytest', 'tests/test_prompt_runner.py', '-v',
        "--basetemp=$runDir\unit-tmp")
    Write-Host '=== Full project tests ==='
    Invoke-Tv2Python -Arguments @('-m', 'pytest', '-q', "--basetemp=$runDir\full-tmp")

    Write-Host '=== Offline benchmark ==='
    $mockFile = Join-Path $runDir 'mock.json'
    Invoke-Tv2Python -Arguments @('-m', 'src.runner.compare_prompts', '--mock',
        '--all-samples', '--summary', '--output', $mockFile)
    $mock = Get-Content -LiteralPath $mockFile -Raw | ConvertFrom-Json
    $mockRuns = @($mock.rows | Where-Object status -eq 'evaluated')
    $blocked = @($mock.rows | Where-Object status -eq 'blocked')
    if ($mockRuns.Count -ne 28 -or $blocked.Count -ne 3 -or
        @($mockRuns | Where-Object { -not $_.json_valid -or $_.decision -ne 'Accept' }).Count -ne 0) {
        throw 'Unexpected mock benchmark result. Inspect mock.json.'
    }
    Write-Host 'Offline checks passed: 28 evaluated, 3 blocked.'
    if (-not $Live) {
        Write-Host "Offline results: $runDir"
        Write-Host 'Rerun with -Live for real model requests.'
        return
    }

    Write-Host '=== Provider preflight (no secrets printed) ==='
    $preflight = @'
import os
import sys
import requests
from dotenv import load_dotenv
from src.runner.model_runner import DEFAULT_GEMINI_MODEL
load_dotenv(".env")
models = [os.getenv("PRIMARY_MODEL", DEFAULT_GEMINI_MODEL).strip(),
          os.getenv("SECONDARY_MODEL", "qwen3.5:4b").strip()]
if not all(models) or len(set(models)) != 2:
    sys.exit("Configure two distinct model names in .env.")
if any(m.startswith("gemini-") for m in models):
    key = os.getenv("GEMINI_API_KEY", "").strip()
    if not key or key.startswith("your_"):
        sys.exit("GEMINI_API_KEY is missing or a placeholder. Edit .env privately.")
    print("Gemini key is configured (live request still required).")
local_models = [m for m in models if not m.startswith("gemini-")]
if local_models:
    try:
        base = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
        response = requests.get(base + "/api/tags", timeout=5)
        response.raise_for_status()
        available = {m.get("name") or m.get("model") for m in response.json()["models"]}
    except (requests.RequestException, KeyError, ValueError, TypeError):
        sys.exit("Ollama is not reachable. Install/start it and pull the configured model.")
    missing = set(local_models) - available
    if missing:
        sys.exit("Missing Ollama model(s): " + ", ".join(sorted(missing)))
    print("Configured Ollama model is available.")
'@
    $preflight | & $Python -
    if ($LASTEXITCODE -ne 0) {
        throw 'Provider preflight failed. Fix the configuration shown above.'
    }

    Write-Host '=== Live smoke benchmark (4 calls) ==='
    $smokeFile = Join-Path $runDir 'live-smoke.json'
    Invoke-Tv2Python -Arguments @('-m', 'src.runner.compare_prompts', '--live',
        '--include-raw', '--summary', '--output', $smokeFile)
    $smoke = Get-Content -LiteralPath $smokeFile -Raw | ConvertFrom-Json
    if (@($smoke.rows | Where-Object status -eq 'model_error').Count -gt 0) {
        throw "Provider error. Inspect $smokeFile before spending more quota."
    }

    Write-Host '=== Live full benchmark (up to 28 calls) ==='
    $liveFile = Join-Path $runDir 'live.json'
    Invoke-Tv2Python -Arguments @('-m', 'src.runner.compare_prompts', '--live',
        '--all-samples', '--include-raw', '--summary', '--output', $liveFile)
    $liveData = Get-Content -LiteralPath $liveFile -Raw | ConvertFrom-Json
    if (@($liveData.rows | Where-Object status -eq 'model_error').Count -gt 0) {
        Write-Warning 'Some real requests failed. Inspect live.json before marking the benchmark complete.'
    }

    Write-Host '=== Real pipeline on S01 (two models, bounded retries) ==='
    $e2e = @'
import sys
import json
from pathlib import Path
from src.contracts import PipelineRequest
from src.pipeline import SafeAIPipeline
raw = Path("samples/S01_safe_generate.txt").read_text(encoding="utf-8")
pipeline = SafeAIPipeline(log_path=Path(sys.argv[1]))
records = pipeline.execute(PipelineRequest("S01", "generate", raw, use_mock=False))
for r in records:
    print(json.dumps({"model": r.model_name, "decision": r.final_decision,
                      "json_valid": r.validation.valid if r.validation else None,
                      "qa_passed": r.qa.tests_passed if r.qa else None,
                      "qa_total": r.qa.tests_total if r.qa else None}))
if len(records) != 2:
    sys.exit("Expected two model audit records.")
'@
    $e2e | & $Python - (Join-Path $runDir 'e2e-audit.jsonl')
    if ($LASTEXITCODE -ne 0) {
        throw 'End-to-end run failed. Inspect the audit file.'
    }
    Write-Host "Results: $runDir"
    Write-Host 'Review the live metrics and audit decisions before commit/push.'
}
finally {
    $env:PYTEST_DISABLE_PLUGIN_AUTOLOAD = $PreviousPluginSetting
    Pop-Location
}
