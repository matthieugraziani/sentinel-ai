"""
Tests for scanner.http_scanner and scanner.owasp_scorer.
Network and TLS checks are isolated; HTTP responses are mocked for deterministic tests.
"""
from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest
import requests
import responses as resp_lib  # type: ignore[import]

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner.http_scanner import Finding, PinnedIPAdapter, scan
from scanner.owasp_scorer import build_report


@pytest.fixture(autouse=True)
def isolate_network_checks(monkeypatch):
    """Keep the test suite deterministic and prevent real outbound connections."""
    def fake_getaddrinfo(host, port, *args, **kwargs):
        if host.endswith(".invalid"):
            raise socket.gaierror("name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr("scanner.http_scanner.socket.getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr("scanner.http_scanner._check_tls_certificate", lambda url, addresses=None: [])


class TestTargetValidation:
    def test_rejects_private_ipv4_by_default(self):
        result = scan("http://127.0.0.1")
        assert result.error is not None
        assert "non-public IP" in result.error

    def test_rejects_private_ipv6_by_default(self):
        result = scan("http://[::1]")
        assert result.error is not None
        assert "non-public IP" in result.error

    def test_rejects_hostname_resolving_to_private_ip(self, monkeypatch):
        monkeypatch.setattr(
            "scanner.http_scanner.socket.getaddrinfo",
            lambda *args, **kwargs: [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.8", 80))
            ],
        )
        result = scan("http://private.example")
        assert result.error is not None
        assert "10.0.0.8" in result.error

    def test_rejects_unsupported_scheme(self):
        result = scan("file:///etc/passwd")
        assert result.error is not None
        assert "http://" in result.error

    def test_rejects_credentials_in_url(self):
        result = scan("https://user:password@example.com")
        assert result.error is not None
        assert "Credentials" in result.error

    def test_rejects_non_positive_timeout(self):
        result = scan("http://127.0.0.1", timeout=0, allow_private=True)
        assert result.error == "Timeout must be greater than zero."


class TestResponseSizeLimit:
    @resp_lib.activate
    def test_large_response_body_is_truncated(self):
        body = "A" * (2 * 1024 * 1024) + "Traceback (most recent call last)"
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body=body,
            status=200,
        )
        result = scan("https://example.com", profile="passive")
        assert any(f.title == "Response body analysis truncated" for f in result.findings)
        assert not any("Traceback" in f.title for f in result.findings)

    @resp_lib.activate
    def test_small_response_body_is_analyzed_normally(self):
        body = "Traceback (most recent call last)"
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body=body,
            status=200,
        )
        result = scan("https://example.com", profile="passive")
        assert any("Python traceback" in f.title for f in result.findings)
        assert not any(f.title == "Response body analysis truncated" for f in result.findings)


class TestRedirectSafety:
    @resp_lib.activate
    def test_does_not_follow_redirects(self):
        target = "https://example.com"
        redirected = "http://127.0.0.1/private"
        resp_lib.add(
            resp_lib.GET,
            target,
            status=302,
            headers={"Location": redirected},
        )
        _mock_sensitive_paths(target)
        result = scan(target)
        assert result.status_code == 302
        assert all(call.request.url != redirected for call in resp_lib.calls)


# ---------------------------------------------------------------------------
# Fixture helpers
# ---------------------------------------------------------------------------

def _minimal_headers() -> dict:
    return {"Content-Type": "text/html; charset=utf-8"}


def _secure_headers() -> dict:
    return {
        "Content-Type": "text/html; charset=utf-8",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=(), microphone=()",
        "X-DNS-Prefetch-Control": "off",
        "Cache-Control": "no-store",
    }


def _mock_sensitive_paths(base: str = "https://example.com") -> None:
    """Register 404 responses for all sensitive path probes."""
    paths = [
        "/.git/HEAD", "/.env", "/wp-login.php", "/admin",
        "/phpinfo.php", "/server-status", "/actuator",
        "/swagger-ui.html", "/api/swagger.json", "/.DS_Store",
    ]
    for p in paths:
        resp_lib.add(resp_lib.GET, base + p, status=404)
    resp_lib.add(resp_lib.OPTIONS, base, status=200, headers={"Allow": "GET, POST, HEAD"})
    # passthrough TRACE → 405
    resp_lib.add("TRACE", base, status=405)


# ---------------------------------------------------------------------------
# 1. Security headers
# ---------------------------------------------------------------------------

class TestSecurityHeaders:
    @resp_lib.activate
    def test_missing_headers_produce_high_findings(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_minimal_headers(), status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        severities = {f.severity for f in result.findings}
        assert "high" in severities

    @resp_lib.activate
    def test_secure_headers_no_high_findings(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        high = [f for f in result.findings if f.severity in ("critical", "high")]
        assert high == []


# ---------------------------------------------------------------------------
# 2. Information disclosure
# ---------------------------------------------------------------------------

class TestInformationDisclosure:
    @resp_lib.activate
    def test_server_version_disclosure(self):
        h = {**_secure_headers(), "Server": "Apache/2.4.51 (Ubuntu)"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "disclosure" in f.title.lower() and "Server" in f.title]
        assert found
        assert "Apache/2.4.51" in found[0].evidence

    @resp_lib.activate
    def test_stack_trace_in_body(self):
        resp_lib.add(
            resp_lib.GET, "https://example.com",
            headers=_minimal_headers(),
            body="<html>Traceback (most recent call last):\n  File app.py line 42\n</html>",
            status=500,
        )
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "stack trace" in f.title.lower() or "traceback" in f.evidence.lower()]
        assert found
        assert found[0].severity == "high"

    @resp_lib.activate
    def test_debug_page_critical(self):
        resp_lib.add(
            resp_lib.GET, "https://example.com",
            headers=_minimal_headers(),
            body="<html><title>Laravel</title><p>Whoops! Exception</p></html>",
            status=200,
        )
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if f.severity == "critical" and "debug" in f.title.lower()]
        assert found



# ---------------------------------------------------------------------------
# 2b. Error and secret disclosure
# ---------------------------------------------------------------------------

class TestErrorAndSecretDisclosure:
    @resp_lib.activate
    def test_database_error_signature_detected(self):
        body = "<html>You have an error in your SQL syntax near SELECT</html>"
        resp_lib.add(
            resp_lib.GET, "https://example.com",
            headers=_minimal_headers(), body=body, status=500,
        )
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if f.title == "Database error details exposed"]
        assert found
        assert found[0].severity == "medium"

    @resp_lib.activate
    def test_aws_key_marker_detected_without_leaking_value(self):
        secret = "AKIAIOSFODNN7EXAMPLE"
        resp_lib.add(
            resp_lib.GET, "https://example.com",
            headers=_minimal_headers(), body=f"<html>config: {secret}</html>", status=200,
        )
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if f.title == "Potential secret material exposed in response"]
        assert found
        assert found[0].severity == "high"
        assert secret not in found[0].evidence

    @resp_lib.activate
    def test_private_key_marker_is_critical_and_redacted(self):
        marker = "-----BEGIN RSA PRIVATE KEY-----"
        resp_lib.add(
            resp_lib.GET, "https://example.com",
            headers=_minimal_headers(), body=f"<pre>{marker}</pre>", status=200,
        )
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if f.title == "Potential secret material exposed in response"]
        assert found
        assert found[0].severity == "critical"
        assert marker not in found[0].evidence


# ---------------------------------------------------------------------------
# 3. HTTPS / TLS
# ---------------------------------------------------------------------------

class TestHTTPS:
    @resp_lib.activate
    def test_http_no_redirect_flagged(self):
        resp_lib.add(resp_lib.GET, "http://example.com", headers=_minimal_headers(), status=200)
        _mock_sensitive_paths("http://example.com")
        result = scan("http://example.com")
        found = [f for f in result.findings if "HTTPS redirect" in f.title]
        assert found

    @resp_lib.activate
    def test_http_with_https_redirect_not_flagged(self):
        resp_lib.add(
            resp_lib.GET, "http://example.com",
            headers={**_minimal_headers(), "Location": "https://example.com"},
            status=301,
        )
        _mock_sensitive_paths("http://example.com")
        result = scan("http://example.com")
        assert not [f for f in result.findings if "No HTTPS redirect" in f.title]

    @resp_lib.activate
    def test_hsts_max_age_too_short(self):
        h = {**_secure_headers(), "Strict-Transport-Security": "max-age=3600"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "max-age too short" in f.title]
        assert found
        assert found[0].severity == "medium"

    @resp_lib.activate
    def test_hsts_missing_includesubdomains(self):
        h = {**_secure_headers(), "Strict-Transport-Security": "max-age=31536000"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "includeSubDomains" in f.title]
        assert found

    @resp_lib.activate
    def test_mixed_content_detected(self):
        body = '<html><script src="http://cdn.evil.com/lib.js"></script></html>'
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), body=body, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "Mixed content" in f.title]
        assert found
        assert found[0].severity == "medium"


# ---------------------------------------------------------------------------
# 4. CORS
# ---------------------------------------------------------------------------

class TestCORS:
    @resp_lib.activate
    def test_wildcard_cors(self):
        h = {**_secure_headers(), "Access-Control-Allow-Origin": "*"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "CORS" in f.title and "wildcard" in f.title.lower()]
        assert found

    @resp_lib.activate
    def test_cors_wildcard_with_credentials(self):
        h = {
            **_secure_headers(),
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Credentials": "true",
        }
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "credentials" in f.title.lower() and "CORS" in f.title]
        assert found
        assert found[0].severity == "high"


# ---------------------------------------------------------------------------
# 5. Cookies
# ---------------------------------------------------------------------------

class TestCookies:
    @resp_lib.activate
    def test_cookie_missing_httponly(self):
        h = {**_secure_headers(), "Set-Cookie": "session=abc123; Path=/"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "HttpOnly" in f.title]
        assert found

    @resp_lib.activate
    def test_cookie_missing_secure_on_https(self):
        h = {**_secure_headers(), "Set-Cookie": "session=abc123; HttpOnly; SameSite=Lax"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "Secure flag" in f.title]
        assert found

    @resp_lib.activate
    def test_cookie_missing_samesite(self):
        h = {**_secure_headers(), "Set-Cookie": "session=abc123; HttpOnly; Secure"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "SameSite" in f.title]
        assert found

    @resp_lib.activate
    def test_cookie_value_containing_attribute_names_does_not_count_as_flags(self):
        h = {
            **_secure_headers(),
            "Set-Cookie": "session=secure-httponly-samesite; Path=/",
        }
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()

        result = scan("https://example.com")
        titles = [finding.title for finding in result.findings]

        assert any("missing Secure flag" in title for title in titles)
        assert any("missing HttpOnly flag" in title for title in titles)
        assert any("missing SameSite attribute" in title for title in titles)

    @resp_lib.activate
    def test_cookie_attributes_are_case_insensitive_and_exact(self):
        h = {
            **_secure_headers(),
            "Set-Cookie": "session=abc123; sEcUrE; HTTPONLY; SameSite=Lax",
        }
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()

        result = scan("https://example.com")
        cookie_findings = [
            finding for finding in result.findings
            if finding.title.startswith("Cookie 'session'")
        ]

        assert not cookie_findings

    @resp_lib.activate
    def test_cookie_values_are_redacted_from_all_finding_evidence(self):
        secret = "session-super-secret-value"
        h = {
            **_secure_headers(),
            "Set-Cookie": f"session={secret}; Path=/; SameSite=None",
        }
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()

        result = scan("https://example.com")
        cookie_findings = [
            finding for finding in result.findings
            if finding.title.startswith("Cookie 'session'")
        ]

        assert cookie_findings
        assert all(secret not in finding.evidence for finding in cookie_findings)
        assert all("session=<redacted>" in finding.evidence for finding in cookie_findings)
        assert all("samesite" in finding.evidence for finding in cookie_findings)


# ---------------------------------------------------------------------------
# 6. HTML body checks
# ---------------------------------------------------------------------------

class TestHTMLBody:
    @resp_lib.activate
    def test_form_without_csrf_token(self):
        body = '<html><form method="POST" action="/login"><input name="user"><input name="pass"></form></html>'
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), body=body, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "CSRF" in f.title]
        assert found
        assert found[0].severity == "high"

    @resp_lib.activate
    def test_form_with_csrf_token_not_flagged(self):
        body = '<html><form method="POST"><input name="csrf_token" value="abc"><input name="pass"></form></html>'
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), body=body, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "CSRF" in f.title]
        assert not found

    @resp_lib.activate
    def test_directory_listing(self):
        body = "<html><title>Index of /</title><p>Parent Directory</p></html>"
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), body=body, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "Directory listing" in f.title]
        assert found
        assert found[0].severity == "high"

    @resp_lib.activate
    def test_external_script_without_sri(self):
        body = '<html><script src="https://cdn.jquery.com/jquery.min.js"></script></html>'
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), body=body, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "SRI" in f.title or "Subresource Integrity" in f.title]
        assert found
        assert found[0].severity == "medium"

    @resp_lib.activate
    def test_inline_script_flagged(self):
        body = "<html><script>alert(1)</script></html>"
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), body=body, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "Inline JavaScript" in f.title]
        assert found


# ---------------------------------------------------------------------------
# 7. URL parameter checks
# ---------------------------------------------------------------------------

class TestURLParams:
    @resp_lib.activate
    def test_password_in_url_flagged(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com?password=hunter2")
        found = [f for f in result.findings if "Sensitive parameter" in f.title]
        assert found
        assert found[0].severity == "high"

    @resp_lib.activate
    def test_benign_params_not_flagged(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com?page=2&sort=asc")
        found = [f for f in result.findings if "Sensitive parameter" in f.title]
        assert not found


# ---------------------------------------------------------------------------
# 8. Sensitive paths
# ---------------------------------------------------------------------------

class TestSensitivePaths:
    @resp_lib.activate
    def test_git_exposed(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), status=200)
        resp_lib.add(resp_lib.GET, "https://example.com/.git/HEAD", status=200, body="ref: refs/heads/main")
        for path in ["/.env", "/wp-login.php", "/admin", "/phpinfo.php",
                     "/server-status", "/actuator", "/swagger-ui.html",
                     "/api/swagger.json", "/.DS_Store"]:
            resp_lib.add(resp_lib.GET, "https://example.com" + path, status=404)
        resp_lib.add(resp_lib.OPTIONS, "https://example.com", status=200, headers={"Allow": "GET, HEAD"})
        result = scan("https://example.com")
        found = [f for f in result.findings if ".git" in f.title]
        assert found
        assert found[0].severity == "critical"

    @resp_lib.activate
    def test_env_file_exposed(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), status=200)
        resp_lib.add(resp_lib.GET, "https://example.com/.env", status=200, body="DB_PASSWORD=secret")
        for path in ["/.git/HEAD", "/wp-login.php", "/admin", "/phpinfo.php",
                     "/server-status", "/actuator", "/swagger-ui.html",
                     "/api/swagger.json", "/.DS_Store"]:
            resp_lib.add(resp_lib.GET, "https://example.com" + path, status=404)
        resp_lib.add(resp_lib.OPTIONS, "https://example.com", status=200, headers={"Allow": "GET, HEAD"})
        result = scan("https://example.com")
        found = [f for f in result.findings if ".env" in f.title]
        assert found
        assert found[0].severity == "critical"


# ---------------------------------------------------------------------------
# 9. CSP quality
# ---------------------------------------------------------------------------

class TestCSPQuality:
    @resp_lib.activate
    def test_unsafe_inline_csp(self):
        h = {**_secure_headers(), "Content-Security-Policy": "default-src 'self' 'unsafe-inline'"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "unsafe-inline" in f.title]
        assert found

    @resp_lib.activate
    def test_wildcard_csp_high(self):
        h = {**_secure_headers(), "Content-Security-Policy": "default-src *"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "wildcard" in f.title.lower() and "CSP" in f.title]
        assert found
        assert found[0].severity == "high"


# ---------------------------------------------------------------------------
# 10. Rate limiting
# ---------------------------------------------------------------------------

class TestRateLimiting:
    @resp_lib.activate
    def test_no_rate_limit_headers_flagged(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_secure_headers(), status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "rate-limit" in f.title.lower()]
        assert found

    @resp_lib.activate
    def test_rate_limit_headers_not_flagged(self):
        h = {**_secure_headers(), "X-RateLimit-Limit": "100", "X-RateLimit-Remaining": "95"}
        resp_lib.add(resp_lib.GET, "https://example.com", headers=h, status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        found = [f for f in result.findings if "rate-limit" in f.title.lower()]
        assert not found


# ---------------------------------------------------------------------------
# 11. Misc / scoring
# ---------------------------------------------------------------------------

class TestScoring:
    def test_connection_error(self):
        result = scan("https://this-does-not-exist-sentinelai-test.invalid")
        assert result.error is not None

    @resp_lib.activate
    def test_risk_score_increases_with_findings(self):
        resp_lib.add(resp_lib.GET, "https://clean.com", headers=_secure_headers(), status=200)
        _mock_sensitive_paths("https://clean.com")
        resp_lib.add(resp_lib.GET, "https://vuln.com", headers=_minimal_headers(), status=200)
        _mock_sensitive_paths("https://vuln.com")
        assert scan("https://vuln.com").risk_score > scan("https://clean.com").risk_score

    @resp_lib.activate
    def test_response_time_populated(self):
        resp_lib.add(resp_lib.GET, "https://example.com", headers=_minimal_headers(), status=200)
        _mock_sensitive_paths()
        result = scan("https://example.com")
        assert result.response_time_ms is not None and result.response_time_ms >= 0


class TestReflectedInput:
    @resp_lib.activate
    def test_unescaped_special_query_value_is_flagged(self):
        target = "https://example.com/search?q=%3Cimg%20src%3Dx%3E"
        body = "<html><body>Results for <img src=x></body></html>"
        resp_lib.add(
            resp_lib.GET,
            target,
            headers=_secure_headers(),
            body=body,
            status=200,
        )
        _mock_sensitive_paths()
        result = scan(target)
        found = [f for f in result.findings if "reflected input" in f.title.lower()]
        assert found
        assert found[0].owasp_id == "A03:2021"
        assert found[0].severity == "medium"
        assert "img" not in found[0].evidence

    @resp_lib.activate
    def test_html_escaped_query_value_is_not_flagged(self):
        target = "https://example.com/search?q=%3Cscript%3E"
        body = "<html><body>Results for &lt;script&gt;</body></html>"
        resp_lib.add(
            resp_lib.GET,
            target,
            headers=_secure_headers(),
            body=body,
            status=200,
        )
        _mock_sensitive_paths()
        result = scan(target)
        found = [f for f in result.findings if "reflected input" in f.title.lower()]
        assert not found


class TestBuildReport:
    def _make_result(self, findings):
        from scanner.http_scanner import ScanResult
        r = ScanResult(url="https://example.com", status_code=200)
        r.findings = findings
        return r

    def test_empty_grade_a(self):
        r = build_report(self._make_result([]))
        assert r.grade == "A" and r.score == 0.0

    def test_high_findings_degrade_grade(self):
        findings = [Finding("A05:2021", "X", "high", "") for _ in range(3)]
        r = build_report(self._make_result(findings))
        assert r.grade in ("C", "D", "F")

    def test_owasp_categories_listed(self):
        findings = [Finding("A05:2021", "X", "low", ""), Finding("A03:2021", "Y", "high", "")]
        r = build_report(self._make_result(findings))
        ids = [c.split(" — ")[0] for c in r.owasp_categories]
        assert "A05:2021" in ids and "A03:2021" in ids

    def test_breakdown_counts(self):
        findings = [
            Finding("A05:2021", "A", "high", ""),
            Finding("A05:2021", "B", "medium", ""),
            Finding("A05:2021", "C", "medium", ""),
            Finding("A05:2021", "D", "low", ""),
        ]
        r = build_report(self._make_result(findings))
        assert r.breakdown["high"] == 1
        assert r.breakdown["medium"] == 2
        assert r.breakdown["low"] == 1


class TestScanProfiles:
    @resp_lib.activate
    def test_passive_profile_makes_no_follow_up_http_requests(self):
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body="<html>ok</html>",
            status=200,
        )

        result = scan("https://example.com", profile="passive")

        assert result.error is None
        assert len(resp_lib.calls) == 1
        assert resp_lib.calls[0].request.method == "GET"

    @resp_lib.activate
    def test_standard_profile_respects_path_probe_budget(self):
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body="<html>ok</html>",
            status=200,
        )
        _mock_sensitive_paths()

        result = scan(
            "https://example.com",
            profile="standard",
            max_path_probes=2,
        )

        assert result.error is None
        path_gets = [
            call for call in resp_lib.calls
            if call.request.method == "GET" and call.request.url.rstrip("/") != "https://example.com"
        ]
        assert len(path_gets) == 2

    def test_rejects_unknown_profile(self):
        result = scan("https://example.com", profile="aggressive")
        assert result.error == "Profile must be either 'passive' or 'standard'."

    def test_rejects_path_probe_budget_out_of_range(self):
        result = scan("https://example.com", max_path_probes=11)
        assert result.error == "max_path_probes must be between 0 and 10."



class TestBearerAuthentication:
    @resp_lib.activate
    def test_bearer_token_is_sent_to_initial_request_in_passive_mode(self):
        token = "test-token-do-not-log"
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body="<html>ok</html>",
            status=200,
        )

        result = scan(
            "https://example.com",
            profile="passive",
            bearer_token=token,
        )

        assert result.error is None
        assert resp_lib.calls[0].request.headers["Authorization"] == f"Bearer {token}"
        assert token not in repr(result)
        assert token not in " ".join(
            finding.evidence for finding in result.findings
        )

    @resp_lib.activate
    def test_bearer_token_is_sent_to_follow_up_requests(self):
        token = "test-token-do-not-log"
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body="<html>ok</html>",
            status=200,
        )
        _mock_sensitive_paths()

        result = scan("https://example.com", bearer_token=token)

        assert result.error is None
        assert resp_lib.calls
        assert all(
            call.request.headers.get("Authorization") == f"Bearer {token}"
            for call in resp_lib.calls
        )
        assert token not in repr(result)

    def test_rejects_empty_or_multiline_bearer_token(self):
        empty = scan("https://example.com", bearer_token=" ")
        multiline = scan("https://example.com", bearer_token="secret\nforged")

        assert empty.error == "Bearer token must be a non-empty single-line string."
        assert multiline.error == "Bearer token must be a non-empty single-line string."


class TestCookieAuthentication:
    @resp_lib.activate
    def test_cookie_header_is_sent_to_initial_request_without_leaking(self):
        cookie = "sessionid=fixture-secret"
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body="<html>ok</html>",
            status=200,
        )

        result = scan(
            "https://example.com",
            profile="passive",
            cookie_header=cookie,
        )

        assert result.error is None
        assert resp_lib.calls[0].request.headers["Cookie"] == cookie
        assert cookie not in repr(result)
        assert cookie not in " ".join(f.evidence for f in result.findings)

    @resp_lib.activate
    def test_cookie_header_is_sent_to_follow_up_requests(self):
        cookie = "sessionid=fixture-secret"
        resp_lib.add(
            resp_lib.GET,
            "https://example.com",
            headers=_secure_headers(),
            body="<html>ok</html>",
            status=200,
        )
        _mock_sensitive_paths()

        result = scan("https://example.com", cookie_header=cookie)

        assert result.error is None
        assert resp_lib.calls
        assert all(
            call.request.headers.get("Cookie") == cookie
            for call in resp_lib.calls
        )
        assert cookie not in repr(result)

    def test_rejects_cookie_authentication_over_http(self):
        result = scan(
            "http://example.com",
            allow_private=True,
            cookie_header="sessionid=secret",
        )

        assert result.error == "Cookie authentication requires an HTTPS target."

    def test_rejects_empty_or_multiline_cookie_header(self):
        empty = scan("https://example.com", cookie_header=" ")
        multiline = scan("https://example.com", cookie_header="sessionid=x\nforged=y")

        assert empty.error == "Cookie header must be a non-empty single-line string."
        assert multiline.error == "Cookie header must be a non-empty single-line string."

    def test_rejects_multiple_authentication_methods(self):
        result = scan(
            "https://example.com",
            bearer_token="bearer-secret",
            cookie_header="sessionid=cookie-secret",
        )

        assert result.error == (
            "Choose either Bearer authentication or Cookie authentication, not both."
        )



class TestPinnedTransport:
    def test_adapter_pins_ip_and_preserves_tls_hostname(self, monkeypatch):
        adapter = PinnedIPAdapter("example.com", ["93.184.216.34"])
        request = requests.Request("GET", "https://example.com/private").prepare()
        captured = {}
        sentinel = object()

        def capture(**kwargs):
            captured.update(kwargs)
            return sentinel

        monkeypatch.setattr(adapter.poolmanager, "connection_from_host", capture)
        connection = adapter.get_connection_with_tls_context(
            request, verify=True, proxies={}, cert=None
        )

        assert connection is sentinel
        assert captured["host"] == "93.184.216.34"
        assert captured["scheme"] == "https"
        assert captured["pool_kwargs"]["server_hostname"] == "example.com"
        assert captured["pool_kwargs"]["assert_hostname"] == "example.com"

    def test_adapter_rejects_environment_proxy(self):
        adapter = PinnedIPAdapter("example.com", ["93.184.216.34"])
        request = requests.Request("GET", "https://example.com").prepare()

        with pytest.raises(requests.exceptions.InvalidProxyURL):
            adapter.get_connection_with_tls_context(
                request, verify=True, proxies={"https": "http://proxy.invalid"}, cert=None
            )

    def test_scan_session_does_not_trust_environment(self):
        from scanner.http_scanner import _build_scan_session

        session = _build_scan_session(
            "https://example.com", ["93.184.216.34"], {"User-Agent": "test"}
        )
        try:
            assert session.trust_env is False
            assert isinstance(session.get_adapter("https://"), PinnedIPAdapter)
            assert isinstance(session.get_adapter("http://"), PinnedIPAdapter)
        finally:
            session.close()


@pytest.mark.parametrize(
    "exception",
    [
        requests.exceptions.ConnectionError,
        requests.exceptions.Timeout,
        requests.exceptions.RequestException,
    ],
)
def test_request_errors_do_not_leak_url_query_secrets(monkeypatch, exception):
    from scanner.http_scanner import _build_scan_session

    secret = "request-error-secret"

    class FailingSession:
        def get(self, *args, **kwargs):
            raise exception(
                "request failed for https://example.com/path?access_token="
                + secret
            )

        def close(self):
            pass

    monkeypatch.setattr(
        "scanner.http_scanner._build_scan_session",
        lambda *args, **kwargs: FailingSession(),
    )

    result = scan("https://example.com/path?access_token=" + secret, profile="passive")

    assert result.error is not None
    assert secret not in result.error
