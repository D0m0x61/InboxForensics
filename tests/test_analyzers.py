import pytest
from ibf.analyzers.headers import HeaderAnalyzer, _lookalike
from ibf.analyzers.urls import URLAnalyzer
from ibf.analyzers.content import ContentAnalyzer


MOCK_EMAIL_PHISHING = {
    "from": '"PayPal Support" <noreply@paypa1.com>',
    "reply_to": "collect@evil.xyz",
    "subject": "URGENT: Your account has been suspended",
    "date": "Mon, 1 Jan 2024 10:00:00 +0000",
    "message_id": "<test@test>",
    "received": ["hop1", "hop2"],
    "body_plain": "Your account has been suspended. Please verify immediately. Click here to confirm your credentials.",
    "body_html": '<a href="http://paypal.com.evil.xyz/login">https://paypal.com</a>',
    "urls": ["http://paypal.com.evil.xyz/login?verify=1"],
    "raw_headers": {"Message-ID": "<test>", "Date": "Mon, 1 Jan 2024"},
}

MOCK_EMAIL_LEGIT = {
    "from": "newsletter@github.com",
    "reply_to": "",
    "subject": "Your monthly GitHub digest",
    "date": "Mon, 1 Jan 2024 10:00:00 +0000",
    "message_id": "<legit@github.com>",
    "received": ["hop1"],
    "body_plain": "Here is your monthly digest from GitHub.",
    "body_html": "",
    "urls": ["https://github.com/yourusername"],
    "raw_headers": {"Message-ID": "<legit@github.com>", "Date": "Mon, 1 Jan 2024"},
}


def test_header_detects_mismatch():
    result = HeaderAnalyzer().analyze(MOCK_EMAIL_PHISHING)
    assert result["score"] > 0
    assert len(result["findings"]) > 0


def test_header_clean_email():
    result = HeaderAnalyzer().analyze(MOCK_EMAIL_LEGIT)
    assert result["score"] < 40


def test_lookalike_detection():
    assert _lookalike("paypal", "paypa1") is True
    assert _lookalike("google", "googIe") is True
    assert _lookalike("amazon", "github") is False


def test_url_suspicious():
    result = URLAnalyzer().analyze(MOCK_EMAIL_PHISHING)
    assert result["score"] > 0
    assert len(result["urls_analyzed"]) > 0


def test_url_clean():
    result = URLAnalyzer().analyze(MOCK_EMAIL_LEGIT)
    assert result["score"] < 40


def test_content_urgency():
    result = ContentAnalyzer().analyze(MOCK_EMAIL_PHISHING)
    assert result["score"] > 0
    assert len(result["findings"]) > 0


def test_content_clean():
    result = ContentAnalyzer().analyze(MOCK_EMAIL_LEGIT)
    assert result["score"] < 30
