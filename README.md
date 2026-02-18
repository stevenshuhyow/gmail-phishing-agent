# Gmail Phishing Agent

Agent that connects to a Google (Gmail) account, detects phishing emails in the inbox, **moves them to Spam** (same as marking as spam in Gmail), and **keeps a persistent log** of all phishing emails that were found in the inbox.

## What it does

1. **Connects** to Gmail via OAuth2 (you sign in once in the browser).
2. **Scans** messages in the inbox using configurable heuristics (urgency language, credential requests, suspicious links, sender mismatch).
3. **Moves** detected phishing emails to Spam (adds `SPAM` label, removes `INBOX` — same as “Mark as spam” in Gmail).
4. **Logs** every phishing email that was in the inbox to `phishing_inbox_log.json` (message id, subject, sender, snippet, confidence, reasons, and that it was moved to spam).

## Setup

### 1. Google Cloud project and OAuth credentials

1. Go to [Google Cloud Console](https://console.cloud.google.com/).
2. Create or select a project.
3. Enable the **Gmail API**: APIs & Services → Library → search “Gmail API” → Enable.
4. Create OAuth 2.0 credentials: APIs & Services → Credentials → Create Credentials → OAuth client ID.
   - For **CLI only**: Application type **Desktop app**. Download the JSON and save as `credentials.json`.
   - For **Web app** (browser “Connect Gmail”): Application type **Web application**. Add Authorized redirect URI: `http://localhost:5000/oauth2callback`. Download the JSON and save as `credentials.json` (same file; web and desktop can share one client if you add both types).

### 2. Install dependencies

```bash
cd gmail-phishing-agent
python3 -m venv .venv
source .venv/bin/activate   # or .venv\Scripts\activate on Windows
pip install -r requirements.txt
```

### 3. Config (optional)

- Copy `config.example.json` to `config.json` and adjust if needed.
- `phishing_detection`: turn heuristics on/off and set `min_confidence_score` (0–1).
- `dry_run: true`: only detect and log; do not move messages to spam.

### 4. LLM (optional) – AI phishing classification

You can use an LLM endpoint to classify emails as phishing/scam. Any **OpenAI-compatible API** works. Supported **providers** (set `llm.provider`): `openai`, **`fireworks`** (Fireworks AI).

1. Set `llm.enabled` to `true` in `config.json`.
2. Set your API key:
   - In config: `"api_key": "sk-..."`  
   - Or set the env var: `OPENAI_API_KEY=sk-...`
3. For **OpenAI** or **Azure**: set `base_url` to `null` (or your Azure endpoint) and `model` (e.g. `gpt-4o-mini`, `gpt-4o`).
4. For **another provider** (Ollama, Groq, etc.): set `base_url` to the API base (e.g. `https://api.openai.com/v1` or `http://localhost:11434/v1` for Ollama) and `model` to the model name.

**Strategies:**

- `llm_only`: use only the LLM to decide (no heuristics).
- `heuristics_only`: use only heuristics (default when LLM is disabled).
- `combine`: run both; flag as phishing if either heuristics or the LLM says phishing (above `llm.min_confidence`).

Example `config.json` snippet for OpenAI:

```json
"llm": {
  "enabled": true,
  "strategy": "combine",
  "api_key": "sk-your-key",
  "base_url": null,
  "model": "gpt-4o-mini",
  "min_confidence": 0.5
}
```

For **Ollama** (local):

```json
"llm": {
  "enabled": true,
  "strategy": "combine",
  "api_key": null,
  "base_url": "http://localhost:11434/v1",
  "model": "llama3.2",
  "min_confidence": 0.5
}
```

**Fireworks AI** (use `provider: "fireworks"`; endpoint and key are set automatically):

Get an API key at [fireworks.ai](https://fireworks.ai), then either set it in config or as `FIREWORKS_API_KEY` in the environment:

```json
"llm": {
  "enabled": true,
  "provider": "fireworks",
  "strategy": "combine",
  "api_key": null,
  "model": "accounts/fireworks/models/llama-v3p1-8b-instruct",
  "min_confidence": 0.5
}
```

With env: `export FIREWORKS_API_KEY=your-key`. You can use any [Fireworks model](https://fireworks.ai/models) for the `model` field (e.g. `accounts/fireworks/models/llama-v3p1-8b-instruct`, `accounts/fireworks/models/mixtral-8x7b-instruct`).

## Usage

### Option A: Web app (sign in with Google in the browser)

Run the app and open **http://localhost:5000** in your browser. Click **Connect Gmail** to sign in with Google and grant access; then use the dashboard to run a scan.

```bash
python app.py
```

Requires OAuth client type **Web application** with redirect URI `http://localhost:5000/oauth2callback` (see Setup).

### Option B: CLI

**First run** will open a browser for you to sign in to Google and grant access.

```bash
# Scan inbox, move phishing to spam, and log (uses config.json or config.example.json)
python agent.py

# Dry run: only detect and log, do not move to spam
python agent.py --dry-run

# Limit how many inbox messages to scan
python agent.py --max-emails 200

# Custom log file
python agent.py --log /path/to/phishing_log.json
```

## Phishing log

All phishing emails that were in the inbox are appended to the log file (default: `phishing_inbox_log.json`). Each entry includes:

- `message_id`, `subject`, `sender`, `snippet`
- `confidence`, `reasons`
- `action_taken`: `"moved_to_spam"` or `"would_move_to_spam"` (dry run)
- `recorded_at`: ISO timestamp

## Security and safety

- **Credentials**: Keep `credentials.json` and `token.json` private; add them to `.gitignore` (they are listed in the repo’s `.gitignore`).
- **Scopes**: The agent only requests `gmail.readonly` and `gmail.modify` (no send or delete).
- **Dry run**: Use `--dry-run` or `dry_run: true` in config to test without moving any messages.

## Extending detection

- **Heuristics**: Adjust `min_confidence_score` and the toggles in `phishing_detection`; add patterns in `phishing_detector.py` (e.g. `URGENCY_PHRASES`, `CREDENTIAL_PHRASES`).
- **LLM**: Enable `llm` in config and set your OpenAI-compatible endpoint; the agent sends subject, sender, and body to the LLM and uses the returned `is_phishing`, `confidence`, and `reasons`.
