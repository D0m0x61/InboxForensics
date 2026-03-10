from __future__ import annotations

import re
from bs4 import BeautifulSoup

URGENCY_EN = [
    r'\baccount.{0,20}(suspended|blocked|limited|disabled)\b',
    r'\bverify.{0,20}(immediately|now|urgent|asap)\b',
    r'\b(immediate|urgent|action required|act now)\b',
    r'\b(48|24|12)\s*hours?\b',
    r'\bclick\s+(here|below|the link)\b',
    r'\bconfirm\s+your\s+(identity|account|details|password)\b',
    r'\bunusual\s+(activity|login|sign.in)\b',
]

URGENCY_IT = [
    r'\bconto.{0,20}(sospeso|bloccato|limitato|disabilitato)\b',
    r'\bverifica.{0,20}(immediatamente|subito|urgente)\b',
    r'\b(urgente|azione richiesta|agisci ora)\b',
    r'\b(48|24|12)\s*ore\b',
    r'\bclicca\s+(qui|il link|qui sotto)\b',
    r'\bconferma.{0,20}(identità|account|dati|password)\b',
    r'\battività.{0,20}(insolita|anomala|sospetta)\b',
]

CRED_PATTERNS = [
    r'<input[^>]*type=["\']password["\']',
    r'<form[^>]*action=["\']https?://',
    r'enter\s+your\s+(password|pin|credential)',
    r'inserisci\s+(la\s+tua\s+)?(password|pin|credenziali)',
]

SUBJECT_URGENCY = [
    "urgent", "action required", "verify", "suspended", "blocked",
    "alert", "warning", "important", "immediate",
    "urgente", "verifica", "sospeso",
]


def _text(html: str, plain: str) -> str:
    if html:
        try:
            return BeautifulSoup(html, "html.parser").get_text(separator=" ").lower()
        except Exception:
            pass
    return plain.lower()


class ContentAnalyzer:
    def analyze(self, email: dict) -> dict:
        findings = []
        score = 0

        text = _text(email.get("body_html", ""), email.get("body_plain", ""))
        html = email.get("body_html", "").lower()

        hits = sum(1 for p in URGENCY_EN + URGENCY_IT if re.search(p, text, re.IGNORECASE))
        if hits >= 3:
            findings.append(f"High urgency language ({hits} patterns matched)")
            score += 35
        elif hits >= 1:
            findings.append(f"Urgency language ({hits} patterns matched)")
            score += 15

        for p in CRED_PATTERNS:
            if re.search(p, html, re.IGNORECASE):
                findings.append("Credential harvesting form detected in HTML body")
                score += 40
                break

        if any(kw in email.get("subject", "").lower() for kw in SUBJECT_URGENCY):
            findings.append("Urgency keyword in subject line")
            score += 15

        if html:
            for a in BeautifulSoup(html, "html.parser").find_all("a", href=True):
                href = a.get("href", "")
                display = a.get_text().strip()
                if display.startswith("http") and href.startswith("http"):
                    if display[:30].lower() != href[:30].lower():
                        findings.append("Link display text differs from actual URL")
                        score += 25
                        break

        return {
            "score": min(score, 100),
            "findings": findings,
            "urgency_hits": hits,
        }
