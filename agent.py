"""
Gmail Phishing Agent: find phishing emails in inbox, move to spam, and keep a log.
"""
from __future__ import annotations

import argparse
import json
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from auth import get_gmail_service
from phishing_detector import detect_phishing, get_email_text_parts, PhishingResult, _get_header
from llm_detector import detect_phishing_with_llm
from tracker import record_phishing_from_inbox, DEFAULT_LOG_PATH

CONFIG_PATH = Path(__file__).parent / "config.json"

# Provider presets (OpenAI-compatible endpoints)
LLM_PROVIDERS = {
    "fireworks": {
        "base_url": "https://api.fireworks.ai/inference/v1",
        "api_key_env": "FIREWORKS_API_KEY",
    },
    "openai": {
        "base_url": None,
        "api_key_env": "OPENAI_API_KEY",
    },
}


def _resolve_llm_endpoint(llm_config: dict) -> dict:
    """Resolve api_key, base_url, model from llm config and provider preset."""
    provider = (llm_config.get("provider") or "").strip().lower() or "openai"
    preset = LLM_PROVIDERS.get(provider) or LLM_PROVIDERS["openai"]
    api_key = llm_config.get("api_key") or os.environ.get(preset["api_key_env"]) or os.environ.get("OPENAI_API_KEY")
    base_url = llm_config.get("base_url") if llm_config.get("base_url") is not None else preset.get("base_url")
    return {
        "api_key": api_key,
        "base_url": base_url,
        "model": llm_config.get("model", "gpt-4o-mini"),
        "min_confidence": float(llm_config.get("min_confidence", 0.5)),
    }


def load_config() -> dict:
    path = CONFIG_PATH
    if not path.exists():
        path = Path(__file__).parent / "config.example.json"
    with open(path) as f:
        return json.load(f)


def list_message_ids(service, label_ids: list[str] | None = None, max_results: int = 500) -> list[str]:
    """List IDs of messages with the given label(s). Default INBOX."""
    label_ids = label_ids or ["INBOX"]
    response = (
        service.users()
        .messages()
        .list(userId="me", labelIds=label_ids, maxResults=max_results)
        .execute()
    )
    messages = response.get("messages") or []
    return [m["id"] for m in messages]


def list_inbox_message_ids(service, max_results: int = 500) -> list[str]:
    """List IDs of messages currently in INBOX."""
    return list_message_ids(service, label_ids=["INBOX"], max_results=max_results)


def get_message(service, message_id: str) -> dict:
    """Fetch full message with payload (headers + body)."""
    return (
        service.users()
        .messages()
        .get(userId="me", id=message_id, format="full")
        .execute()
    )


def _get_message_date(message: dict) -> str:
    """Return a readable date string for the email (from Date header or internalDate)."""
    payload = message.get("payload") or {}
    headers = payload.get("headers") or []
    date_header = _get_header(headers, "Date")
    if date_header:
        return date_header.strip()
    internal = message.get("internalDate")
    if internal:
        try:
            ts = int(internal) / 1000.0
            return datetime.utcfromtimestamp(ts).strftime("%Y-%m-%d %H:%M UTC")
        except (ValueError, TypeError, OSError):
            pass
    return ""


def move_to_spam(service, message_id: str) -> None:
    """Move message to spam: add SPAM label, remove INBOX. Same as marking as spam in UI."""
    service.users().messages().modify(
        userId="me",
        id=message_id,
        body={
            "addLabelIds": ["SPAM"],
            "removeLabelIds": ["INBOX"],
        },
    ).execute()


def run_agent(
    *,
    service=None,
    dry_run: bool = False,
    max_emails: int = 500,
    config_overrides: Optional[dict] = None,
    log_path: Path = DEFAULT_LOG_PATH,
    progress: Optional[dict] = None,
) -> dict:
    """
    Run the phishing agent: scan inbox, detect phishing, move to spam, and log.
    Returns stats: { "scanned", "phishing_found", "moved_to_spam", "dry_run", "phishing_emails" }.
    If progress dict is provided, it is updated with "total", "scanned" for a progress bar.
    """
    config = load_config()
    if config_overrides:
        _deep_merge(config, config_overrides)

    ph_config = config.get("phishing_detection") or {}
    dry_run = dry_run or config.get("dry_run", False)
    auto_move_to_spam = config.get("auto_move_to_spam", False)

    if service is None:
        service = get_gmail_service()
    scan_label = (config.get("scan_label") or "INBOX").strip().upper()
    if scan_label not in ("INBOX", "SPAM"):
        scan_label = "INBOX"
    label_ids = [scan_label]
    message_ids = list_message_ids(service, label_ids=label_ids, max_results=max_emails)
    if progress is not None:
        progress["total"] = len(message_ids)
        progress["scanned"] = 0
    stats = {"scanned": 0, "phishing_found": 0, "moved_to_spam": 0, "dry_run": dry_run, "phishing_emails": [], "scanned_emails": [], "scan_label": scan_label}

    for msg_id in message_ids:
        try:
            message = get_message(service, msg_id)
        except Exception as e:
            print(f"Skip message {msg_id}: {e}")
            continue

        stats["scanned"] += 1
        if progress is not None:
            progress["scanned"] = stats["scanned"]
        llm_config = config.get("llm") or {}
        use_llm = llm_config.get("enabled", False)
        strategy = llm_config.get("strategy", "combine")  # llm_only | heuristics_only | combine

        if use_llm and strategy == "llm_only":
            parts = get_email_text_parts(message)
            resolved = _resolve_llm_endpoint(llm_config)
            llm_result = detect_phishing_with_llm(
                subject=parts["subject"],
                sender=parts["sender"],
                snippet=parts["snippet"],
                body=parts["body"],
                api_key=resolved["api_key"],
                base_url=resolved["base_url"],
                model=resolved["model"],
            )
            result = PhishingResult(
                is_phishing=llm_result.is_phishing and llm_result.confidence >= resolved["min_confidence"],
                confidence=llm_result.confidence,
                reasons=llm_result.reasons,
                message_id=message.get("id", ""),
                subject=parts["subject"],
                sender=parts["sender"],
                snippet=parts["snippet"][:200],
            )
        else:
            result = detect_phishing(
                message,
                use_urgency_keywords=ph_config.get("urgency_keywords", True),
                use_credential_requests=ph_config.get("credential_requests", True),
                use_suspicious_links=ph_config.get("suspicious_links", True),
                use_sender_mismatch=ph_config.get("sender_mismatch", True),
                min_confidence=float(ph_config.get("min_confidence_score", 0.4)),
            )

        if use_llm and strategy == "combine":
            parts = get_email_text_parts(message)
            resolved = _resolve_llm_endpoint(llm_config)
            llm_result = detect_phishing_with_llm(
                subject=parts["subject"],
                sender=parts["sender"],
                snippet=parts["snippet"],
                body=parts["body"],
                api_key=resolved["api_key"],
                base_url=resolved["base_url"],
                model=resolved["model"],
            )
            llm_min = resolved["min_confidence"]
            llm_says_phishing = llm_result.is_phishing and llm_result.confidence >= llm_min
            result = PhishingResult(
                is_phishing=result.is_phishing or llm_says_phishing,
                confidence=min(1.0, (result.confidence + llm_result.confidence) / 2.0) if (result.is_phishing or llm_says_phishing) else result.confidence,
                reasons=result.reasons + [f"llm:{r}" for r in llm_result.reasons],
                message_id=result.message_id,
                subject=result.subject,
                sender=result.sender,
                snippet=result.snippet,
            )
            if result.is_phishing and not result.reasons:
                result = PhishingResult(
                    is_phishing=True,
                    confidence=result.confidence,
                    reasons=llm_result.reasons or ["llm_flagged"],
                    message_id=result.message_id,
                    subject=result.subject,
                    sender=result.sender,
                    snippet=result.snippet,
                )

        stats["scanned_emails"].append({
            "date": _get_message_date(message),
            "sender": result.sender,
            "subject": result.subject,
            "likelihood": round(result.confidence, 2),
        })
        if not result.is_phishing:
            continue

        stats["phishing_found"] += 1
        stats["phishing_emails"].append({
            "date": _get_message_date(message),
            "sender": result.sender,
            "subject": result.subject,
            "snippet": result.snippet,
            "reasons": result.reasons,
            "confidence": round(result.confidence, 2),
        })
        # Track all phishing that landed in inbox (before we move it)
        record_phishing_from_inbox(
            result,
            "moved_to_spam" if not dry_run else "would_move_to_spam",
            log_path=log_path,
        )
        print(f"Phishing: id={result.message_id} subject={result.subject[:60]!r} confidence={result.confidence:.2f} reasons={result.reasons}")

        if dry_run:
            print("  [dry run] would move to spam")
            continue

        # Only move to spam if enabled in config, and we're scanning INBOX (SPAM folder emails stay there)
        if auto_move_to_spam and scan_label != "SPAM":
            try:
                move_to_spam(service, result.message_id)
                stats["moved_to_spam"] += 1
            except Exception as e:
                print(f"  Failed to move to spam: {e}")

    return stats


def _deep_merge(base: dict, overrides: dict) -> None:
    for k, v in overrides.items():
        if k in base and isinstance(base[k], dict) and isinstance(v, dict):
            _deep_merge(base[k], v)
        else:
            base[k] = v


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Gmail Phishing Agent: move phishing emails from inbox to spam and log them."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Only detect and log; do not move messages to spam",
    )
    parser.add_argument(
        "--max-emails",
        type=int,
        default=500,
        help="Max inbox messages to scan (default 500)",
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=DEFAULT_LOG_PATH,
        help="Path to phishing inbox log JSON",
    )
    args = parser.parse_args()

    stats = run_agent(
        dry_run=args.dry_run,
        max_emails=args.max_emails,
        log_path=args.log,
    )
    print("\nDone.", stats)


if __name__ == "__main__":
    main()
