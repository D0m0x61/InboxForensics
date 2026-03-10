from __future__ import annotations

import re
import tldextract

BRANDS = [
    "paypal", "amazon", "google", "microsoft", "apple", "netflix",
    "intesa", "unicredit", "poste", "inps", "agenzia", "banca",
]

FREE_PROVIDERS = {
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com",
    "libero.it", "alice.it", "tin.it",
}


def _domain(addr: str) -> str:
    m = re.search(r'@([\w.\-]+)', addr)
    return m.group(1).lower() if m else ""


def _display_name(addr: str) -> str:
    m = re.match(r'^"?([^"<]+)"?\s*<', addr)
    return m.group(1).strip().lower() if m else ""


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            curr.append(min(prev[j + 1] + 1, curr[j] + 1, prev[j] + (ca != cb)))
        prev = curr
    return prev[-1]


def _lookalike(brand: str, candidate: str) -> bool:
    if abs(len(brand) - len(candidate)) > 3:
        return False
    if brand in candidate or candidate in brand:
        return len(candidate) - len(brand) <= 3
    return _levenshtein(brand, candidate) <= 2


class HeaderAnalyzer:
    def analyze(self, email: dict) -> dict:
        findings = []
        score = 0

        from_d = _domain(email["from"])
        reply_d = _domain(email["reply_to"])
        name = _display_name(email["from"])
        raw = email["raw_headers"]

        if email["reply_to"] and reply_d and from_d != reply_d:
            findings.append(f"Reply-To domain mismatch ({reply_d} ≠ {from_d})")
            score += 30

        for brand in BRANDS:
            if brand in name and brand not in from_d:
                findings.append(f"Brand impersonation: '{brand}' in display name, not in sender domain")
                score += 40
                break

        if len(email["received"]) > 5:
            findings.append(f"Long received chain ({len(email['received'])} hops)")
            score += 10

        if from_d in FREE_PROVIDERS:
            for brand in BRANDS:
                if brand in name:
                    findings.append(f"Brand display name sent from free provider ({from_d})")
                    score += 35
                    break

        for h in ["Message-ID", "Date"]:
            if not raw.get(h):
                findings.append(f"Missing header: {h}")
                score += 10

        ext = tldextract.extract(from_d)
        for brand in BRANDS:
            if brand != ext.domain and _lookalike(brand, ext.domain.lower()):
                findings.append(f"Lookalike domain: '{from_d}' resembles '{brand}'")
                score += 35
                break

        return {
            "score": min(score, 100),
            "findings": findings,
            "from_domain": from_d,
            "reply_to_domain": reply_d,
        }
