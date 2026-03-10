from __future__ import annotations

import re
import urllib.parse

import tldextract

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".work", ".date", ".stream", ".download", ".zip", ".mov",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "short.link",
    "rebrand.ly", "cutt.ly", "is.gd", "buff.ly",
}

PHISH_KEYWORDS = [
    "login", "signin", "verify", "secure", "account", "update",
    "confirm", "banking", "password", "credential", "wallet",
    "suspended", "unusual", "alert", "limited", "access",
]

BRANDS = ["paypal", "amazon", "google", "microsoft", "apple",
          "netflix", "intesa", "unicredit", "poste", "inps"]

IP_RE = re.compile(r'https?://(\d{1,3}\.){3}\d{1,3}')


class URLAnalyzer:
    def analyze(self, email: dict) -> dict:
        urls = email.get("urls", [])
        if not urls:
            return {"score": 0, "findings": [], "urls_analyzed": []}

        analyzed = []
        top_score = 0

        for url in urls[:30]:
            uf = []
            us = 0

            try:
                parsed = urllib.parse.urlparse(url)
                ext = tldextract.extract(url)
                domain = f"{ext.domain}.{ext.suffix}".lower()
                combined = parsed.path.lower() + parsed.query.lower() + parsed.netloc.lower()
            except Exception:
                continue

            if IP_RE.match(url):
                uf.append("IP address used as host")
                us += 40

            if domain in URL_SHORTENERS:
                uf.append("URL shortener detected")
                us += 25

            tld = f".{ext.suffix}"
            if tld in SUSPICIOUS_TLDS:
                uf.append(f"Suspicious TLD: {tld}")
                us += 25

            matched = [kw for kw in PHISH_KEYWORDS if kw in combined]
            if matched:
                uf.append(f"Suspicious keywords in URL: {', '.join(matched[:3])}")
                us += min(len(matched) * 10, 30)

            subdomains = ext.subdomain.lower().split(".") if ext.subdomain else []
            for brand in BRANDS:
                if brand in subdomains and brand not in ext.domain:
                    uf.append(f"Brand '{brand}' abused in subdomain of unrelated domain")
                    us += 45
                    break

            if len(subdomains) > 3:
                uf.append(f"Excessive subdomain nesting ({len(subdomains)} levels)")
                us += 15

            if parsed.scheme == "http":
                uf.append("Non-HTTPS URL")
                us += 10

            analyzed.append({
                "url": url[:200],
                "domain": domain,
                "score": min(us, 100),
                "findings": uf,
            })
            top_score = max(top_score, us)

        findings = list({f for a in analyzed for f in a["findings"]})

        return {
            "score": min(top_score, 100),
            "findings": findings[:10],
            "urls_analyzed": analyzed,
        }
