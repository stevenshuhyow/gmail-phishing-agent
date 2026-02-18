"""
Phishing detection using heuristics on email headers and body.
Extensible so you can add ML or external APIs later.
"""
from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from email.utils import parseaddr
from typing import List, Optional
from urllib.parse import urlparse

# Common phishing / social-engineering phrases (case-insensitive)
URGENCY_PHRASES = [
    r"\bverify\s+(your\s+)?account\b",
    r"\baccount\s+(suspended|locked|disabled)\b",
    r"\bconfirm\s+(your\s+)?(identity|account)\b",
    r"\bclick\s+here\b",
    r"\bact\s+now\b",
    r"\burgent\b",
    r"\bimmediately\b",
    r"\bwithin\s+\d+\s+(hours|minutes)\b",
    r"\bpassword\s+expir",
    r"\bupdate\s+(your\s+)?(payment|billing)\b",
    r"\bunusual\s+activity\b",
    r"\bsign\s+in\s+to\s+verify\b",
    r"\bsecure\s+your\s+account\b",
    r"\bverify\s+it['\u2019]s\s+you\b",
    r"\breset\s+(your\s+)?password\b",
    r"\bwinning\s+(notification|prize)\b",
    r"\bclaim\s+(your\s+)?(prize|reward)\b",
]

# Request for sensitive info
CREDENTIAL_PHRASES = [
    r"\benter\s+(your\s+)?(password|credentials)\b",
    r"\bprovide\s+(your\s+)?(ssn|social\s+security)\b",
    r"\bbank\s+account\s+number\b",
    r"\bcredit\s+card\s+number\b",
    r"\bpassword\s+and\s+username\b",
]

# Link href vs display text mismatch pattern (simplified: look for http and potential mismatches)
LINK_PATTERN = re.compile(
    r'<a\s+[^>]*href\s*=\s*["\']([^"\']+)["\'][^>]*>([^<]*)</a>',
    re.IGNORECASE | re.DOTALL,
)
# Also plain URLs
URL_PATTERN = re.compile(
    r"https?://([^\s<>\"'\u201c\u201d]+)",
    re.IGNORECASE,
)


def _extract_domain(email_address: str) -> Optional[str]:
    """Extract domain from an email address."""
    if not email_address or "@" not in email_address:
        return None
    return email_address.strip().split("@")[-1].lower()


def _domain_is_suspicious(domain: str) -> bool:
    """Heuristic: free email or known sketchy TLDs."""
    if not domain:
        return False
    free_domains = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com", "aol.com"}
    if domain in free_domains:
        return False  # Not suspicious by itself
    # Newer or less common TLDs often used in phishing
    suspicious_tlds = {".xyz", ".top", ".work", ".click", ".link", ".tk", ".ml", ".ga", ".cf"}
    return any(domain.endswith(tld) for tld in suspicious_tlds)


def _get_header(headers: List[dict], name: str) -> Optional[str]:
    """Get first header value by name (case-insensitive)."""
    name_lower = name.lower()
    for h in headers:
        if (h.get("name") or "").lower() == name_lower:
            return h.get("value")
    return None


def get_email_text_parts(message: dict) -> dict:
    """Extract subject, sender, snippet, body from a Gmail API message (for LLM)."""
    payload = message.get("payload") or {}
    headers = payload.get("headers") or []
    return {
        "subject": _get_header(headers, "Subject") or "",
        "sender": _get_header(headers, "From") or "",
        "snippet": (message.get("snippet") or "")[:500],
        "body": _decode_body(payload),
    }


def _decode_body(payload: dict) -> str:
    """Decode body from Gmail API message payload (plain + html)."""
    if "body" in payload and payload["body"].get("data"):
        try:
            return base64.urlsafe_b64decode(payload["body"]["data"]).decode("utf-8", errors="replace")
        except Exception:
            pass
    if "parts" in payload:
        out = []
        for part in payload["parts"]:
            if part.get("mimeType") in ("text/plain", "text/html") and part.get("body", {}).get("data"):
                try:
                    out.append(
                        base64.urlsafe_b64decode(part["body"]["data"]).decode(
                            "utf-8", errors="replace"
                        )
                    )
                except Exception:
                    pass
        return "\n".join(out)
    return ""


@dataclass
class PhishingResult:
    is_phishing: bool
    confidence: float
    reasons: list[str]
    message_id: str
    subject: str
    sender: str
    snippet: str


def detect_phishing(
    message: dict,
    *,
    use_urgency_keywords: bool = True,
    use_credential_requests: bool = True,
    use_suspicious_links: bool = True,
    use_sender_mismatch: bool = True,
    min_confidence: float = 0.4,
) -> PhishingResult:
    """
    Run heuristics on a Gmail API message and return a PhishingResult.
    """
    reasons: list[str] = []
    score = 0.0
    payload = message.get("payload") or {}
    headers = payload.get("headers") or []
    message_id = message.get("id", "")

    subject = _get_header(headers, "Subject") or ""
    from_val = _get_header(headers, "From") or ""
    display_name, sender_addr = parseaddr(from_val)
    sender_domain = _extract_domain(sender_addr)
    snippet = (message.get("snippet") or "")[:500]

    # Combine body for analysis
    body = _decode_body(payload)
    text = (subject + " " + snippet + " " + body).lower()

    # 1) Urgency / social engineering language
    if use_urgency_keywords:
        for pattern in URGENCY_PHRASES:
            if re.search(pattern, text, re.IGNORECASE):
                reasons.append("urgency_or_verification_language")
                score += 0.25
                break

    # 2) Request for credentials / sensitive info
    if use_credential_requests:
        for pattern in CREDENTIAL_PHRASES:
            if re.search(pattern, text, re.IGNORECASE):
                reasons.append("credential_or_sensitive_request")
                score += 0.35
                break

    # 3) Suspicious links (href domain != displayed text domain, or suspicious domains)
    if use_suspicious_links and body:
        for match in LINK_PATTERN.finditer(body):
            href_url = match.group(1).strip()
            link_text = match.group(2).strip()
            if not href_url.startswith(("http://", "https://")):
                continue
            try:
                href_domain = urlparse(href_url).netloc.lower()
                if _domain_is_suspicious(href_domain):
                    reasons.append("suspicious_link_domain")
                    score += 0.3
                    break
                # Mismatch: link text that looks like a URL but points elsewhere
                if link_text and (link_text.startswith("http") or ("." in link_text and " " not in link_text)):
                    text_domain = urlparse(link_text if link_text.startswith("http") else "https://" + link_text).netloc.lower()
                    if text_domain and href_domain != text_domain:
                        reasons.append("link_display_mismatch")
                        score += 0.3
                        break
            except Exception:
                pass
        for match in URL_PATTERN.finditer(body):
            try:
                url = match.group(0)
                domain = urlparse(url if url.startswith("http") else "https://" + url).netloc
                if _domain_is_suspicious(domain):
                    reasons.append("suspicious_url_in_body")
                    score += 0.2
                    break
            except Exception:
                pass

    # 4) Sender mismatch: display name suggests company (e.g. "Apple") but address is random
    if use_sender_mismatch and display_name and sender_domain:
        known_brands = {"apple", "google", "microsoft", "amazon", "paypal", "bank", "irs", "fedex", "ups", "netflix"}
        name_lower = display_name.lower()
        if any(brand in name_lower for brand in known_brands) and _domain_is_suspicious(sender_domain):
            reasons.append("sender_display_name_mismatch")
            score += 0.35

    # Cap and decide
    confidence = min(score, 1.0)
    is_phishing = confidence >= min_confidence and len(reasons) >= 1

    return PhishingResult(
        is_phishing=is_phishing,
        confidence=confidence,
        reasons=reasons,
        message_id=message_id,
        subject=subject,
        sender=from_val,
        snippet=snippet[:200],
    )
