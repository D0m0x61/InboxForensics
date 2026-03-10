# InboxForensics

Static analysis tool for email phishing triage. Takes a `.eml` file, runs five independent checks, and outputs a risk score (0–100) with a self-contained HTML report.

No scraping, no active probing. Every check is either local or read-only DNS/API.

---

## How scoring works

Five modules run in sequence, each contributing a weighted share of the final score:

**Headers (20%)** — checks for Reply-To/From domain mismatch, brand names in display name that don't match the sending domain (e.g. "PayPal Support" sent from `gmail.com`), lookalike domains via Levenshtein distance, and missing standard headers.

**SPF / DKIM / DMARC (25%)** — DNS lookups on the sender domain. Flags missing records, SPF with no fail policy (`+all`), DMARC set to `p=none`, absent DKIM signature, and explicit fail results in the `Authentication-Results` header.

**URLs (25%)** — inspects every URL in the body. Flags IP-as-host, URL shorteners, suspicious TLDs (`.tk`, `.xyz`, `.zip`, etc.), phishing keywords in path/query, brand names abused in subdomains (`paypal.com.evil.xyz`), and plain HTTP.

**Domain reputation (20%)** — queries VirusTotal for each unique domain extracted from URLs. Reports malicious/suspicious engine counts and reputation score. Requires a free API key; skipped if not set.

**Content (10%)** — regex patterns for urgency language in English and Italian (`account suspended`, `verifica immediatamente`, etc.), credential harvesting forms in HTML body, urgency keywords in subject line, and link display text that doesn't match the actual href.

Final score: **LOW** 0–39 · **MEDIUM** 40–69 · **HIGH** 70–100

---

## Installation

```bash
git clone https://github.com/D0m0x61/InboxForensics.git
cd InboxForensics
pip install -e .
```

Requires Python 3.10+.

---

## VirusTotal API key (optional)

Without it the tool still runs — domain reputation checks are skipped and that module contributes 0 to the score.

To enable it: register at [virustotal.com](https://www.virustotal.com/gui/join-us), go to your profile → API Key, then:

```bash
# ~/.zshrc
export IBF_VT_KEY=your_key_here
```

Free tier allows 4 requests/minute and 500/day. The tool respects this automatically.

---

## Usage

```bash
python -m ibf --file suspicious.eml
```

```bash
python -m ibf --file suspicious.eml --output report.html --json result.json
```

```
--file      .eml file to analyze (required)
--output    HTML report path       (default: inbox_report.html)
--json      JSON output path       (default: inbox_result.json)
--vt-key    VirusTotal key         (overrides IBF_VT_KEY)
```

**Getting a .eml file**

- Gmail: open the email → ⋮ → "Download message"
- Outlook: File → Save As → `.eml`
- Thunderbird: Message → Save As → File

---

## Output

The HTML report is self-contained (no external dependencies at render time). It shows the overall score ring, a per-module breakdown with progress bars and individual findings, URL-level detail for every link found in the body, and a VirusTotal results table when the key is set.

The JSON output contains the same data in structured form, suitable for piping into other tools or logging.

---

## Tests

Tests cover the three fully local modules (headers, URLs, content) using two hardcoded mock emails — one obvious phishing attempt, one clean newsletter. No network calls, no API keys needed.

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

`auth` and `reputation` are not unit tested since they require live DNS and a VT key respectively.

---

## License

MIT — see [LICENSE](LICENSE).
