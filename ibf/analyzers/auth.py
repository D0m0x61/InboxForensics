from __future__ import annotations

import re

import dns.resolver
import dns.exception


def _domain(addr: str) -> str:
    m = re.search(r'@([\w.\-]+)', addr)
    return m.group(1).lower() if m else ""


async def _txt(domain: str) -> list[str]:
    try:
        return [str(r) for r in dns.resolver.resolve(domain, "TXT", lifetime=5)]
    except Exception:
        return []


class AuthAnalyzer:
    async def analyze(self, email: dict) -> dict:
        findings = []
        score = 0

        from_d = _domain(email["from"])
        if not from_d:
            return {"score": 30, "findings": ["Could not extract sender domain"],
                    "spf": None, "dkim": None, "dmarc": None}

        spf = next((r for r in await _txt(from_d) if "v=spf1" in r), None)
        if not spf:
            findings.append(f"No SPF record for {from_d}")
            score += 25
        elif "-all" not in spf and "~all" not in spf:
            findings.append("SPF record has no fail policy")
            score += 15

        dmarc = next((r for r in await _txt(f"_dmarc.{from_d}") if "v=DMARC1" in r), None)
        if not dmarc:
            findings.append(f"No DMARC record for {from_d}")
            score += 25
        elif "p=none" in dmarc:
            findings.append("DMARC policy is 'none' — monitoring only")
            score += 10

        raw = email["raw_headers"]
        dkim_ok = bool(raw.get("DKIM-Signature") or raw.get("DomainKey-Signature"))
        if not dkim_ok:
            findings.append("No DKIM signature")
            score += 20

        auth_results = raw.get("Authentication-Results", "").lower()
        for proto in ("spf", "dkim", "dmarc"):
            if f"{proto}=fail" in auth_results:
                findings.append(f"Authentication-Results: {proto.upper()} FAIL")
                score += 30

        return {
            "score": min(score, 100),
            "findings": findings,
            "spf": spf,
            "dmarc": dmarc,
            "dkim_signature_present": dkim_ok,
            "from_domain": from_d,
        }
