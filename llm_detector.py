"""
LLM-based phishing/scam detection. Works with any OpenAI-compatible API
(OpenAI, Azure OpenAI, local endpoints like Ollama, etc.).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from typing import List, Optional

from openai import OpenAI

PHISHING_SYSTEM_PROMPT = """You are a security expert classifying emails as phishing/scam or legitimate.

Given the email's subject, sender, and body text, determine if it is a phishing or scam email.

Phishing/scam indicators include:
- Impersonating a known company (e.g. bank, Apple, Microsoft) but from a suspicious address
- Urgency or threats (account suspended, verify now, act immediately)
- Requests for passwords, credentials, or personal/financial information
- Misleading or deceptive links
- Prize/winner notifications, unexpected refunds, or too-good-to-be-true offers
- Spelling/grammar issues or odd formatting typical of scams

Respond with a JSON object only, no other text:
{"is_phishing": true or false, "confidence": 0.0 to 1.0, "reasons": ["short reason 1", "short reason 2"]}

Be concise in reasons. If legitimate, reasons can be empty []."""


@dataclass
class LLMPhishingResult:
    is_phishing: bool
    confidence: float
    reasons: List[str]
    raw_response: Optional[str] = None


def _strip_html(text: str, max_chars: int = 8000) -> str:
    """Remove HTML tags and limit size for the LLM context."""
    if not text:
        return ""
    # Simple tag strip
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:max_chars] if len(text) > max_chars else text


def detect_phishing_with_llm(
    subject: str,
    sender: str,
    snippet: str,
    body: str,
    *,
    api_key: Optional[str] = None,
    base_url: Optional[str] = None,
    model: str = "gpt-4o-mini",
    system_prompt: Optional[str] = None,
) -> LLMPhishingResult:
    """
    Call an LLM endpoint to classify the email as phishing/scam or not.
    Uses OpenAI-compatible API (works with OpenAI, Azure, Ollama, etc.).
    """
    api_key = api_key or os.environ.get("OPENAI_API_KEY")
    if not api_key and not base_url:
        # Some local endpoints (e.g. Ollama) don't require a key
        api_key = "not-needed"

    client = OpenAI(api_key=api_key or "not-needed", base_url=base_url)
    model = model or "gpt-4o-mini"
    prompt_used = system_prompt or PHISHING_SYSTEM_PROMPT

    body_plain = _strip_html(body)
    user_content = f"""Subject: {subject or '(none)'}
From: {sender or '(none)'}

Snippet: {snippet or '(none)'}

Body:
{body_plain or '(no body)'}"""

    try:
        response = client.chat.completions.create(
            model=model,
            messages=[
                {"role": "system", "content": prompt_used},
                {"role": "user", "content": user_content},
            ],
            temperature=0.1,
            max_tokens=500,
        )
        raw = (response.choices[0].message.content or "").strip()
    except Exception as e:
        return LLMPhishingResult(
            is_phishing=False,
            confidence=0.0,
            reasons=[f"llm_error: {e!s}"],
            raw_response=None,
        )

    # Parse JSON from response (allow markdown code block wrapper)
    json_str = raw
    if "```" in raw:
        match = re.search(r"```(?:json)?\s*([\s\S]*?)```", raw)
        if match:
            json_str = match.group(1).strip()
    try:
        data = json.loads(json_str)
    except json.JSONDecodeError:
        return LLMPhishingResult(
            is_phishing=False,
            confidence=0.0,
            reasons=["llm_invalid_json"],
            raw_response=raw,
        )

    is_phishing = bool(data.get("is_phishing", False))
    confidence = float(data.get("confidence", 0.0))
    reasons = list(data.get("reasons") or [])
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    reasons = [str(r) for r in reasons]

    return LLMPhishingResult(
        is_phishing=is_phishing,
        confidence=max(0.0, min(1.0, confidence)),
        reasons=reasons,
        raw_response=raw,
    )
