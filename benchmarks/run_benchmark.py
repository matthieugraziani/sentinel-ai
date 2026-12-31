"""Run the offline detector regression corpus without network access."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scanner.http_scanner import (  # noqa: E402
    _check_error_and_secret_disclosure,
    _check_information_disclosure,
    _check_missing_headers,
    _check_reflected_input,
)

CASES_PATH = Path(__file__).with_name("cases.json")


def load_cases() -> list[dict[str, Any]]:
    """Load the checked-in, deterministic benchmark cases."""
    with CASES_PATH.open(encoding="utf-8") as file:
        cases = json.load(file)
    if not isinstance(cases, list):
        raise ValueError("Benchmark corpus must be a JSON list.")
    return cases


def _detect(case: dict[str, Any]) -> list[str]:
    check = case["check"]
    headers = case.get("headers", {})
    body = case.get("body", "")

    if check == "missing_headers":
        findings = _check_missing_headers(headers)
    elif check == "disclosure":
        findings = _check_information_disclosure(headers, body)
        findings += _check_error_and_secret_disclosure(body)
    elif check == "reflected_input":
        findings = _check_reflected_input(case["url"], body)
    else:
        raise ValueError(f"Unsupported benchmark check: {check}")

    return sorted({finding.title for finding in findings})


def run_benchmark() -> list[dict[str, Any]]:
    """Return one pass/fail record per corpus case; never include response bodies."""
    results = []
    for case in load_cases():
        expected = sorted(set(case["expected_titles"]))
        actual = _detect(case)
        results.append(
            {
                "id": case["id"],
                "passed": actual == expected,
                "expected_titles": expected,
                "actual_titles": actual,
                "missing_titles": sorted(set(expected) - set(actual)),
                "unexpected_titles": sorted(set(actual) - set(expected)),
            }
        )
    return results


def main() -> int:
    results = run_benchmark()
    passed = sum(result["passed"] for result in results)
    print(json.dumps({"passed": passed, "total": len(results), "cases": results}, indent=2))
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
