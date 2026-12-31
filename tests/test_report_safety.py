"""Tests for report-output secret redaction."""
from scanner.report_safety import sanitize_report_data, sanitize_report_text


def test_sanitize_report_text_redacts_credentials_and_url_values():
    value = (
        "Authorization: Bearer abc.def.ghi; Cookie: sessionid=cookie-secret; "
        "api_key=api-secret; https://example.com/path?token=url-secret#private"
    )
    safe = sanitize_report_text(value)

    for secret in ("abc.def.ghi", "cookie-secret", "api-secret", "url-secret", "private"):
        assert secret not in safe
    assert "https://example.com/path" in safe


def test_sanitize_report_data_recurses_through_nested_values():
    data = {"finding": {"evidence": "password=deep-secret"}, "items": ["Bearer token-secret"]}

    safe = str(sanitize_report_data(data))

    assert "deep-secret" not in safe
    assert "token-secret" not in safe
