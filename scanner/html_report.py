"""Self-contained, dependency-free HTML report rendering."""
from __future__ import annotations

from html import escape
from typing import Any

from scanner.http_scanner import ScanResult
from scanner.owasp_scorer import RiskReport
from scanner.report_safety import safe_report_url, sanitize_report_text

_SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _e(value: Any) -> str:
    """HTML-escape untrusted report data."""
    return escape(sanitize_report_text(value), quote=True)


def render_html(result: ScanResult, report: RiskReport, analysis: Any = None) -> str:
    """Render a responsive, standalone HTML report without external assets."""
    counts = {severity: report.breakdown.get(severity, 0) for severity in _SEVERITY_ORDER}
    cards = "".join(
        f'<article class="metric {severity}"><span>{severity.title()}</span>'
        f'<strong>{counts[severity]}</strong></article>'
        for severity in _SEVERITY_ORDER
    )

    findings = sorted(
        result.findings,
        key=lambda finding: _SEVERITY_ORDER.index(finding.severity)
        if finding.severity in _SEVERITY_ORDER
        else len(_SEVERITY_ORDER),
    )
    if findings:
        rows = "".join(
            '<tr data-severity="{severity}"><td><span class="pill {severity}">{severity_label}</span></td>'
            '<td><strong>{title}</strong><small>{owasp}</small></td>'
            '<td>{description}<details><summary>Evidence and remediation</summary>'
            '<p><b>Evidence:</b> {evidence}</p><p><b>Remediation:</b> {remediation}</p>'
            '</details></td></tr>'.format(
                severity=_e(f.severity.lower()),
                severity_label=_e(f.severity.upper()),
                title=_e(f.title),
                owasp=_e(f.owasp_id),
                description=_e(f.description),
                evidence=_e(f.evidence or "Not provided"),
                remediation=_e(f.remediation or "Not provided"),
            )
            for f in findings
        )
    else:
        rows = '<tr><td colspan="3" class="empty">No findings detected.</td></tr>'

    ai_section = ""
    if analysis:
        plan = "".join(f"<li>{_e(step)}</li>" for step in analysis.remediation_plan)
        ai_section = (
            '<section class="panel"><h2>AI analysis</h2>'
            f'<p>{_e(analysis.executive_summary)}</p>'
            f'<p><b>Top priority:</b> {_e(analysis.top_priority)}</p>'
            f'<p><b>Attack narrative:</b> {_e(analysis.attack_narrative)}</p>'
            f'<p><b>Source:</b> {_e(analysis.source)} · '
            f'<b>Confidence:</b> {_e(analysis.confidence)}</p>'
            f'<h3>Remediation plan</h3><ol>{plan}</ol></section>'
        )

    categories = "".join(f"<li>{_e(category)}</li>" for category in report.owasp_categories)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelAI security report</title>
<style>
:root{{color-scheme:dark;--bg:#0b1220;--panel:#131e30;--muted:#9aabc2;--text:#e8eef7;--line:#26364d}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 system-ui,sans-serif}}
main{{max-width:1120px;margin:auto;padding:36px 22px}}header{{display:flex;justify-content:space-between;gap:20px;align-items:center;flex-wrap:wrap}}
h1{{margin:0;font-size:2rem}}h2{{margin-top:0}}.muted,small{{color:var(--muted)}}.panel,.metric{{background:var(--panel);border:1px solid var(--line);border-radius:14px;padding:20px;margin:18px 0}}
.score{{font-size:2.5rem;font-weight:800}}.grade{{font-size:1.2rem;color:#7dd3fc}}
.metrics{{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}}
.metric{{margin:0;display:flex;justify-content:space-between;align-items:center}}.metric strong{{font-size:1.7rem}}
.critical,.high{{color:#fb7185}}.medium{{color:#fbbf24}}.low{{color:#7dd3fc}}.info{{color:#a5b4fc}}
table{{width:100%;border-collapse:collapse}}th,td{{padding:13px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted)}}td small{{display:block}}.pill{{font-size:.75rem;font-weight:700}}details{{margin-top:8px;color:var(--muted)}}summary{{cursor:pointer}}
.controls{{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0}}select,input{{background:#0b1220;color:var(--text);border:1px solid var(--line);padding:10px;border-radius:8px}}
.empty{{text-align:center;padding:30px;color:var(--muted)}}footer{{color:var(--muted);font-size:.85rem;margin-top:30px}}
@media(max-width:700px){{main{{padding:20px 12px}}table{{font-size:.88rem}}th:nth-child(2){{min-width:130px}}}}
</style>
</head>
<body><main>
<header><div><h1>SentinelAI</h1><p class="muted">Security assessment report · {_e(result.timestamp)}</p></div>
<div><div class="score">{_e(report.score)}<span class="muted">/100</span></div><div class="grade">Grade {_e(report.grade)}</div></div></header>
<section class="panel"><h2>Scan overview</h2>
<p><b>Target:</b> {_e(safe_report_url(result.url))}</p><p><b>HTTP status:</b> {_e(result.status_code or "Unavailable")} ·
<b>Response time:</b> {_e(result.response_time_ms or "N/A")} ms</p>
<p>{_e(report.summary)}</p>{f'<p class="critical"><b>Scan error:</b> {_e(result.error)}</p>' if result.error else ''}
</section>
<section class="metrics" aria-label="Findings by severity">{cards}</section>
<section class="panel"><h2>Findings</h2>
<div class="controls"><label for="severity">Severity</label><select id="severity">
<option value="all">All severities</option>
<option value="critical">Critical</option><option value="high">High</option>
<option value="medium">Medium</option><option value="low">Low</option><option value="info">Info</option>
</select><input id="search" type="search" placeholder="Filter findings"></div>
<div style="overflow-x:auto"><table><thead><tr><th>Severity</th><th>Finding</th><th>Details</th></tr></thead>
<tbody id="findings">{rows}</tbody></table></div></section>
<section class="panel"><h2>OWASP categories</h2><ul>{categories or '<li>None recorded</li>'}</ul></section>
{ai_section}
<footer>Generated by SentinelAI. Findings are automated signals, not proof of exploitability. Validate results before remediation.</footer>
</main>
<script>
const severity=document.getElementById('severity'),search=document.getElementById('search');
function filterRows(){{const term=search.value.toLowerCase();for(const row of document.querySelectorAll('#findings tr')){{
const severityMatch=severity.value==='all'||row.dataset.severity===severity.value;
row.hidden=!(severityMatch&&row.textContent.toLowerCase().includes(term));
}}}}
severity.addEventListener('change',filterRows);search.addEventListener('input',filterRows);
</script></body></html>"""
