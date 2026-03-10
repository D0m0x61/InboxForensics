from __future__ import annotations

import email
import email.policy
import re
from pathlib import Path

URL_RE = re.compile(r'https?://[^\s\'"<>\]\)]+', re.IGNORECASE)


def parse_eml(path: Path) -> dict:
    msg = email.message_from_bytes(path.read_bytes(), policy=email.policy.default)

    body_plain = ""
    body_html = ""

    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            if ct == "text/plain":
                body_plain += part.get_content() or ""
            elif ct == "text/html":
                body_html += part.get_content() or ""
    else:
        content = msg.get_content() or ""
        if msg.get_content_type() == "text/plain":
            body_plain = content
        else:
            body_html = content

    urls = list(set(URL_RE.findall(body_plain) + URL_RE.findall(body_html)))

    return {
        "from": str(msg.get("From", "")),
        "reply_to": str(msg.get("Reply-To", "")),
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "received": [str(r) for r in (msg.get_all("Received") or [])],
        "body_plain": body_plain,
        "body_html": body_html,
        "urls": urls,
        "raw_headers": {k: str(v) for k, v in msg.items()},
    }
