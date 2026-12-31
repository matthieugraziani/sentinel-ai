"""Tests for the deterministic offline regression benchmark."""
from __future__ import annotations

import json

from benchmarks.run_benchmark import CASES_PATH, load_cases, run_benchmark


def test_all_benchmark_cases_match_expected_findings():
    results = run_benchmark()

    assert len(results) == 5
    assert all(result["passed"] for result in results)


def test_benchmark_output_never_contains_response_secret_material():
    cases = load_cases()
    assert any(case["id"] == "private-key-marker" for case in cases)

    output = json.dumps(run_benchmark())
    assert "FAKE-TEST-KEY-MATERIAL" not in output


def test_corpus_is_valid_json_list():
    with CASES_PATH.open(encoding="utf-8") as file:
        assert isinstance(json.load(file), list)
