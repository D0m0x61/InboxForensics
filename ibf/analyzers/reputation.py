from __future__ import annotations

import asyncio
import base64

import aiohttp
import tldextract
from rich.console import Console

console = Console()

VT_BASE = "https://www.virustotal.com/api/v3"


def _domains(email: dict) -> list[str]:
    seen = set()
    for url in email.get("urls", [])[:10]:
        ext = tldextract.extract(url)
        if ext.domain and ext.suffix:
            seen.add(f"{ext.domain}.{ext.suffix}".lower())
    return list(seen)


class ReputationAnalyzer:
    def __init__(self, vt_key: str | None):
        self.vt_key = vt_key

    async def analyze(self, email: dict) -> dict:
        if not self.vt_key:
            return {"score": 0, "findings": ["VirusTotal key not set — skipped"], "domains": []}

        domains = _domains(email)
        if not domains:
            return {"score": 0, "findings": ["No domains to check"], "domains": []}

        findings = []
        score = 0
        results = []

        async with aiohttp.ClientSession(headers={"x-apikey": self.vt_key}) as session:
            for domain in domains[:5]:
                await asyncio.sleep(15)  # free tier: 4 req/min
                try:
                    async with session.get(
                        f"{VT_BASE}/domains/{domain}",
                        timeout=aiohttp.ClientTimeout(total=10),
                    ) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            attrs = data.get("data", {}).get("attributes", {})
                            stats = attrs.get("last_analysis_stats", {})
                            malicious = stats.get("malicious", 0)
                            suspicious = stats.get("suspicious", 0)
                            total = sum(stats.values()) or 1
                            rep = attrs.get("reputation", 0)

                            results.append({
                                "domain": domain,
                                "malicious": malicious,
                                "suspicious": suspicious,
                                "total_engines": total,
                                "reputation": rep,
                            })

                            if malicious > 0:
                                findings.append(f"{domain}: {malicious}/{total} engines flag as malicious")
                                score = max(score, min(malicious * 15, 100))
                            elif suspicious > 0:
                                findings.append(f"{domain}: {suspicious}/{total} suspicious")
                                score = max(score, min(suspicious * 8, 60))
                            elif rep < -10:
                                findings.append(f"{domain}: negative reputation ({rep})")
                                score = max(score, 30)

                        elif resp.status == 404:
                            findings.append(f"{domain}: unknown to VirusTotal")
                            score = max(score, 20)
                        elif resp.status == 429:
                            console.print("  [yellow]⚠ VT rate limit — waiting 60s[/yellow]")
                            await asyncio.sleep(60)

                except aiohttp.ClientError as e:
                    findings.append(f"{domain}: lookup failed ({e})")

        return {"score": min(score, 100), "findings": findings, "domains": results}
