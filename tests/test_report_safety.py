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


def test_sanitize_report_data_redacts_sensitive_dictionary_keys():
    data = {
        "Authorization: Bearer key-secret": "value",
        "nested": {"password=key-password": "other-value"},
    }

    safe = str(sanitize_report_data(data))

    assert "key-secret" not in safe
    assert "key-password" not in safe
    assert "[REDACTED]" in safe


def test_sanitize_report_data_preserves_keys_when_redaction_collides():
    data = {"password=first-secret": 1, "password=second-secret": 2}

    safe = sanitize_report_data(data)

    assert len(safe) == 2
    assert list(safe.values()) == [1, 2]
    assert all("first-secret" not in key and "second-secret" not in key for key in safe)
