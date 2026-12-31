#!/usr/bin/env python3
"""
SentinelAI — CLI entry point.

Usage:
    python cli/run.py https://example.com
    python cli/run.py https://example.com --output report.json
    python cli/run.py https://example.com --no-ai
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

# Allow running from repo root without installing
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from ai.analyser import analyse
from scanner.html_report import render_html
from scanner.http_scanner import scan
from scanner.owasp_scorer import SEVERITY_ORDER, build_report
from scanner.report_safety import safe_report_url, sanitize_report_text, sanitize_report_data
from scanner.sarif import to_sarif

# ANSI colours
_C = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "red": "\033[91m",
    "yellow": "\033[93m",
    "green": "\033[92m",
    "cyan": "\033[96m",
    "grey": "\033[90m",
    "white": "\033[97m",
    "magenta": "\033[95m",
}

SEV_COLOR = {
    "critical": _C["red"],
    "high": _C["red"],
    "medium": _C["yellow"],
    "low": _C["cyan"],
    "info": _C["grey"],
}

GRADE_COLOR = {
    "A": _C["green"],
    "B": _C["green"],
    "C": _C["yellow"],
    "D": _C["yellow"],
    "F": _C["red"],
}


def _c(text: str, color: str) -> str:
    return f"{color}{sanitize_report_text(text)}{_C['reset']}"

def _has_failure_severity(findings, threshold: str | None) -> bool:
    """Return whether findings meet or exceed a CI failure threshold."""
    if threshold is None:
        return False
    threshold_index = SEVERITY_ORDER.index(threshold)
    return any(
        f.severity in SEVERITY_ORDER
        and SEVERITY_ORDER.index(f.severity) <= threshold_index
        for f in findings
    )


def _banner() -> None:
    print(f"""
{_C['cyan']}{_C['bold']}
  ███████╗███████╗███╗   ██╗████████╗██╗███╗   ██╗███████╗██╗      █████╗ ██╗
  ██╔════╝██╔════╝████╗  ██║╚══██╔══╝██║████╗  ██║██╔════╝██║     ██╔══██╗██║
  ███████╗█████╗  ██╔██╗ ██║   ██║   ██║██╔██╗ ██║█████╗  ██║     ███████║██║
  ╚════██║██╔══╝  ██║╚██╗██║   ██║   ██║██║╚██╗██║██╔══╝  ██║     ██╔══██║██║
  ███████║███████╗██║ ╚████║   ██║   ██║██║ ╚████║███████╗███████╗██║  ██║██║
  ╚══════╝╚══════╝╚═╝  ╚═══╝   ╚═╝   ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝╚═╝  ╚═╝╚═╝
{_C['reset']}{_C['grey']}  AI-powered OWASP vulnerability scanner  •  github.com/matthieugraziani/sentinel-ai{_C['reset']}
""")


def _section(title: str) -> None:
    print(f"\n{_C['bold']}{_C['white']}{'─'*60}{_C['reset']}")
    print(f"{_C['bold']} {title}{_C['reset']}")
    print(f"{_C['bold']}{_C['white']}{'─'*60}{_C['reset']}")


def _print_finding(f, index: int) -> None:
    color = SEV_COLOR.get(f.severity, _C["white"])
    sev_label = f.severity.upper().ljust(8)
    print(f"  {_C['grey']}{index:02d}{_C['reset']}  {color}[{sev_label}]{_C['reset']}  {_C['bold']}{sanitize_report_text(f.title)}{_C['reset']}")
    print(f"       {_C['grey']}{sanitize_report_text(f.owasp_id)}  —  {sanitize_report_text(f.description)}{_C['reset']}")
    if f.evidence:
        print(f"       {_C['yellow']}Evidence:{_C['reset']} {sanitize_report_text(f.evidence)}")
    if f.remediation:
        print(f"       {_C['green']}Fix:{_C['reset']} {sanitize_report_text(f.remediation)}")
    print()


def _print_report(result, report, analysis=None) -> None:
    _section("SCAN RESULTS")
    print(f"  URL          {_C['cyan']}{safe_report_url(result.url)}{_C['reset']}")
    print(f"  Status       {result.status_code or _c('error', _C['red'])}")
    if result.response_time_ms:
        print(f"  Response     {result.response_time_ms} ms")
    if result.server:
        print(f"  Server       {sanitize_report_text(result.server)}")
    if result.error:
        print(f"  {_c('ERROR', _C['red'])}      {sanitize_report_text(result.error)}")

    grade_col = GRADE_COLOR.get(report.grade, _C["white"])
    print(f"\n  Risk Score   {_c(str(report.score), grade_col)}/100   Grade: {_c(report.grade, grade_col)}")
    print(f"  Summary      {sanitize_report_text(report.summary)}")

    if report.owasp_categories:
        print("\n  OWASP Top-10 coverage:")
        for cat in report.owasp_categories:
            print(f"    {_C['grey']}▸{_C['reset']} {sanitize_report_text(cat)}")

    if result.findings:
        _section(f"FINDINGS  ({len(result.findings)} total)")
        for i, f in enumerate(
            sorted(result.findings, key=lambda x: SEVERITY_ORDER.index(x.severity)), start=1
        ):
            _print_finding(f, i)
    else:
        print(f"\n  {_c('✓ No findings — clean result', _C['green'])}")

    if analysis:
        _section("AI ANALYSIS")
        src_label = _c(f"[source: {sanitize_report_text(analysis.source)}]", _C["grey"])
        print(f"  {_C['bold']}Executive Summary{_C['reset']}  {src_label}")
        print(f"  {sanitize_report_text(analysis.executive_summary)}\n")
        print(f"  {_C['bold']}Top Priority{_C['reset']}")
        print(f"  {_c(analysis.top_priority, _C['red'])}\n")
        print(f"  {_C['bold']}Attack Narrative{_C['reset']}")
        print(f"  {sanitize_report_text(analysis.attack_narrative)}\n")
        print(f"  {_C['bold']}Remediation Plan{_C['reset']}")
        for step in analysis.remediation_plan:
            print(f"  {_C['green']}▸{_C['reset']} {sanitize_report_text(step)}")

    print()


def _to_dict(result, report, analysis=None) -> dict:
    data: dict = {
        "url": safe_report_url(result.url),
        "timestamp": result.timestamp,
        "status_code": result.status_code,
        "response_time_ms": result.response_time_ms,
        "server": result.server,
        "error": result.error,
        "risk_score": report.score,
        "grade": report.grade,
        "summary": report.summary,
        "owasp_categories": report.owasp_categories,
        "breakdown": report.breakdown,
        "findings": [
            {
                "owasp_id": f.owasp_id,
                "title": f.title,
                "severity": f.severity,
                "description": f.description,
                "evidence": f.evidence,
                "remediation": f.remediation,
            }
            for f in result.findings
        ],
    }
    if analysis:
        data["ai_analysis"] = {
            "executive_summary": analysis.executive_summary,
            "top_priority": analysis.top_priority,
            "attack_narrative": analysis.attack_narrative,
            "remediation_plan": analysis.remediation_plan,
            "confidence": analysis.confidence,
            "source": analysis.source,
        }
    return sanitize_report_data(data)


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="sentinelai",
        description="AI-powered OWASP vulnerability scanner",
    )
    parser.add_argument("url", help="Target URL to scan (e.g. https://example.com)")
    parser.add_argument("--output", "-o", metavar="FILE", help="Save JSON report to FILE")
    parser.add_argument("--sarif", metavar="FILE", help="Save a SARIF 2.1.0 report for GitHub Code Scanning")
    parser.add_argument("--html", metavar="FILE", help="Save a standalone interactive HTML report")
    parser.add_argument("--no-ai", action="store_true", help="Skip AI analysis step")
    parser.add_argument(
        "--fail-on", choices=SEVERITY_ORDER, metavar="SEVERITY",
        help="Exit with status 1 when a finding at this severity or higher is detected (CI gate)",
    )
    parser.add_argument(
        "--allow-private",
        action="store_true",
        help="Allow private/local targets (only for systems you own or are authorized to test)",
    )
    parser.add_argument("--timeout", type=int, default=10, help="HTTP timeout in seconds (default: 10)")
    parser.add_argument(
        "--profile", choices=("passive", "standard"), default="standard",
        help="Scan profile: passive (no follow-up probes) or standard (OPTIONS/TRACE and path checks)",
    )
    parser.add_argument(
        "--max-path-probes", type=int, default=10, metavar="N",
        help="Maximum sensitive-path GET probes in standard profile (0-10; default: 10)",
    )
    parser.add_argument(
        "--bearer-token-env",
        metavar="ENV_VAR",
        help="Read an HTTP Bearer token from this environment variable; never pass the token as a CLI argument",
    )
    parser.add_argument(
        "--cookie-env",
        metavar="ENV_VAR",
        help="Read a session Cookie header from this environment variable (HTTPS targets only)",
    )
    args = parser.parse_args()

    bearer_token = None
    if args.bearer_token_env:
        bearer_token = os.environ.get(args.bearer_token_env)
        if not bearer_token:
            parser.error(
                f"Environment variable '{args.bearer_token_env}' is missing or empty."
            )

    cookie_header = None
    if args.cookie_env:
        cookie_header = os.environ.get(args.cookie_env)
        if not cookie_header:
            parser.error(
                f"Environment variable '{args.cookie_env}' is missing or empty."
            )
    if bearer_token is not None and cookie_header is not None:
        parser.error("Choose either --bearer-token-env or --cookie-env, not both.")

    _banner()
    print(f"  Scanning {_c(safe_report_url(args.url), _C['cyan'])} …\n")

    result = scan(
        args.url,
        timeout=args.timeout,
        allow_private=args.allow_private,
        profile=args.profile,
        max_path_probes=args.max_path_probes,
        bearer_token=bearer_token,
        cookie_header=cookie_header,
    )
    report = build_report(result)
    analysis = None if args.no_ai else analyse(result, report)

    _print_report(result, report, analysis)

    if args.output:
        path = Path(args.output)
        path.write_text(json.dumps(_to_dict(result, report, analysis), indent=2), encoding="utf-8")
        print(f"  {_c('✓', _C['green'])} Report saved to {path}\n")

    if args.sarif:
        path = Path(args.sarif)
        path.write_text(json.dumps(to_sarif(result), indent=2), encoding="utf-8")
        print(f"  {_c('✓', _C['green'])} SARIF report saved to {path}\n")

    if args.html:
        path = Path(args.html)
        path.write_text(render_html(result, report, analysis), encoding="utf-8")
        print(f"  {_c('✓', _C['green'])} HTML report saved to {path}\n")

    if _has_failure_severity(result.findings, args.fail_on):
        print(f"  {_c('CI severity gate triggered: ' + args.fail_on, _C['red'])}\n")
        sys.exit(1)
    sys.exit(1 if result.error else 0)


if __name__ == "__main__":
    main()
