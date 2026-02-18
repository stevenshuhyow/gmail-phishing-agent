"""
Persistent log of phishing emails that were in the inbox (for reporting and audit).
"""
import json
from datetime import datetime
from pathlib import Path

from phishing_detector import PhishingResult

DEFAULT_LOG_PATH = Path(__file__).parent / "phishing_inbox_log.json"


def load_log(log_path: Path) -> list[dict]:
    if not log_path.exists():
        return []
    try:
        with open(log_path, "r") as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return []


def save_log(entries: list[dict], log_path: Path) -> None:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "w") as f:
        json.dump(entries, f, indent=2)


def record_phishing_from_inbox(
    result: PhishingResult,
    action_taken: str,
    *,
    log_path: Path = DEFAULT_LOG_PATH,
) -> None:
    """Append one phishing email (that was in inbox) to the log."""
    entries = load_log(log_path)
    entries.append({
        "message_id": result.message_id,
        "subject": result.subject,
        "sender": result.sender,
        "snippet": result.snippet,
        "confidence": result.confidence,
        "reasons": result.reasons,
        "action_taken": action_taken,
        "recorded_at": datetime.utcnow().isoformat() + "Z",
    })
    save_log(entries, log_path)


def get_phishing_inbox_count(log_path: Path = DEFAULT_LOG_PATH) -> int:
    return len(load_log(log_path))
