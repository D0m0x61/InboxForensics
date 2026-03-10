from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json

TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>InboxForensics Report</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #e6edf3; }
  header { padding: 16px 24px; background: #161b22; border-bottom: 1px solid #30363d; }
  header h1 { font-size: 1.1rem; color: #f85149; }
  .score-banner { padding: 24px; text-align: center; }
  .score-ring { display: inline-block; width: 120px; height: 120px; border-radius: 50%;
    border: 8px solid; display: flex; align-items: center; justify-content: center;
    flex-direction: column; margin: 0 auto 12px; }
  .score-num { font-size: 2.2rem; font-weight: 700; }
  .score-label { font-size: 0.8rem; text-transform: uppercase; letter-spacing: 0.1em; }
  .risk-high { border-color: #f85149; color: #f85149; }
  .risk-medium { border-color: #f0883e; color: #f0883e; }
  .risk-low { border-color: #3fb950; color: #3fb950; }
  .content { padding: 0 24px 40px; max-width: 900px; margin: 0 auto; }
  .section { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 16px; margin-bottom: 16px; }
  .section h2 { font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.08em; color: #8b949e; margin-bottom: 12px; }
  .module-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px; }
  .module-name { font-weight: 600; font-size: 0.95rem; }
  .pill { padding: 2px 10px; border-radius: 12px; font-size: 0.75rem; font-weight: 600; }
  .pill-high { background: #3d1a1a; color: #f85149; border: 1px solid #f85149; }
  .pill-medium { background: #2d1e0e; color: #f0883e; border: 1px solid #f0883e; }
  .pill-low { background: #0d2818; color: #3fb950; border: 1px solid #3fb950; }
  .finding { background: #0d1117; border-left: 3px solid #f0883e; padding: 6px 10px; margin: 4px 0;
    border-radius: 0 4px 4px 0; font-size: 0.82rem; }
  .finding-high { border-left-color: #f85149; }
  .meta-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 8px; }
  .meta-item { background: #21262d; border: 1px solid #30363d; border-radius: 4px; padding: 2px 8px; font-size: 0.78rem; }
  .url-item { background: #0d1117; border: 1px solid #21262d; border-radius: 4px; padding: 8px; margin: 4px 0; font-size: 0.78rem; word-break: break-all; }
  .progress-bar { height: 6px; background: #21262d; border-radius: 3px; margin: 6px 0; }
  .progress-fill { height: 100%; border-radius: 3px; }
  table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
  th { text-align: left; padding: 6px 10px; background: #21262d; color: #8b949e; }
  td { padding: 6px 10px; border-bottom: 1px solid #21262d; }
  footer { text-align: center; padding: 20px; font-size: 0.72rem; color: #484f58; }
</style>
</head>
<body>
<header>
  <h1>🎣 InboxForensics Report</h1>
</header>

<div class="score-banner">
  <div class="score-ring {{ risk_class }}">
    <div class="score-num">{{ score }}</div>
    <div class="score-label">/100</div>
  </div>
  <div style="font-size:1.1rem; font-weight:700;" class="{{ risk_class }}">{{ risk }}</div>
  <div style="font-size:0.78rem; color:#8b949e; margin-top:4px;">Generated {{ generated_at }}</div>
</div>

<div class="content">

  <!-- Email metadata -->
  <div class="section">
    <h2>Email metadata</h2>
    <div class="meta-row">
      <span class="meta-item"><b>From:</b> {{ email_from }}</span>
      {% if email_reply_to %}<span class="meta-item"><b>Reply-To:</b> {{ email_reply_to }}</span>{% endif %}
    </div>
    <div class="meta-row">
      <span class="meta-item"><b>Subject:</b> {{ email_subject }}</span>
      <span class="meta-item"><b>Date:</b> {{ email_date }}</span>
    </div>
    <div class="meta-row">
      <span class="meta-item"><b>URLs found:</b> {{ url_count }}</span>
    </div>
  </div>

  <!-- Modules -->
  {% for module_name, module_data, weight in modules %}
  <div class="section">
    <div class="module-header">
      <span class="module-name">{{ module_name }}</span>
      <div style="display:flex; align-items:center; gap:8px;">
        <span style="font-size:0.75rem; color:#8b949e;">weight {{ weight }}%</span>
        <span class="pill {{ 'pill-high' if module_data.score >= 70 else 'pill-medium' if module_data.score >= 40 else 'pill-low' }}">
          {{ module_data.score }}/100
        </span>
      </div>
    </div>
    <div class="progress-bar">
      <div class="progress-fill" style="width:{{ module_data.score }}%; background:{{ '#f85149' if module_data.score >= 70 else '#f0883e' if module_data.score >= 40 else '#3fb950' }};"></div>
    </div>
    {% for f in module_data.findings %}
    <div class="finding {{ 'finding-high' if module_data.score >= 70 else '' }}">⚠ {{ f }}</div>
    {% endfor %}
    {% if not module_data.findings %}
    <div style="font-size:0.8rem; color:#3fb950;">✓ No issues detected</div>
    {% endif %}
  </div>
  {% endfor %}

  <!-- URLs detail -->
  {% if urls_analyzed %}
  <div class="section">
    <h2>URL analysis detail ({{ urls_analyzed|length }})</h2>
    {% for u in urls_analyzed %}
    <div class="url-item">
      <div style="display:flex; justify-content:space-between;">
        <span style="color:#58a6ff;">{{ u.domain }}</span>
        <span class="{{ 'pill pill-high' if u.score >= 70 else 'pill pill-medium' if u.score >= 40 else 'pill pill-low' }}">{{ u.score }}/100</span>
      </div>
      <div style="color:#484f58; margin-top:2px;">{{ u.url }}</div>
      {% for f in u.findings %}<div style="color:#f0883e; font-size:0.75rem;">⚠ {{ f }}</div>{% endfor %}
    </div>
    {% endfor %}
  </div>
  {% endif %}

  <!-- Domain reputation -->
  {% if reputation_domains %}
  <div class="section">
    <h2>VirusTotal domain reputation</h2>
    <table>
      <thead><tr><th>Domain</th><th>Malicious</th><th>Suspicious</th><th>Engines</th><th>Reputation</th></tr></thead>
      <tbody>
        {% for d in reputation_domains %}
        <tr>
          <td>{{ d.domain }}</td>
          <td style="color:{{ '#f85149' if d.malicious > 0 else '#3fb950' }}">{{ d.malicious }}</td>
          <td style="color:{{ '#f0883e' if d.suspicious > 0 else '#3fb950' }}">{{ d.suspicious }}</td>
          <td>{{ d.total_engines }}</td>
          <td style="color:{{ '#f85149' if d.reputation < -10 else '#3fb950' }}">{{ d.reputation }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
  {% endif %}

</div>
<footer>InboxForensics · For research and threat intelligence purposes only</footer>
</body>
</html>
"""


class ReportGenerator:
    def render(self, payload: dict, output_path: Path) -> None:
        from jinja2 import Environment

        score = payload["score"]
        risk = payload["risk"]
        risk_class = "risk-high" if score >= 70 else "risk-medium" if score >= 40 else "risk-low"

        modules = [
            ("Header Analysis", payload["modules"].get("headers", {}), 20),
            ("SPF / DKIM / DMARC", payload["modules"].get("auth", {}), 25),
            ("URL Analysis", payload["modules"].get("urls", {}), 25),
            ("Domain Reputation (VirusTotal)", payload["modules"].get("reputation", {}), 20),
            ("Content / Linguistics", payload["modules"].get("content", {}), 10),
        ]

        html = Environment().from_string(TEMPLATE).render(
            score=score,
            risk=risk,
            risk_class=risk_class,
            generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            email_from=payload["email"]["from"],
            email_reply_to=payload["email"]["reply_to"],
            email_subject=payload["email"]["subject"],
            email_date=payload["email"]["date"],
            url_count=len(payload["email"]["urls"]),
            modules=modules,
            urls_analyzed=payload["modules"].get("urls", {}).get("urls_analyzed", []),
            reputation_domains=payload["modules"].get("reputation", {}).get("domains", []),
        )

        output_path.write_text(html, encoding="utf-8")
