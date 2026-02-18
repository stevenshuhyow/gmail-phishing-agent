"""
Gmail OAuth2 authentication and API client.
Supports desktop (InstalledAppFlow) and web (Flow + redirect_uri) flows.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import List, Optional, Union

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import Flow, InstalledAppFlow
from googleapiclient.discovery import build

# Scopes needed: read mail, modify (add/remove labels including SPAM)
SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify",
]

DEFAULT_CREDENTIALS_PATH = Path(__file__).parent / "credentials.json"
DEFAULT_TOKEN_PATH = Path(__file__).parent / "token.json"


def get_flow_for_web(
    redirect_uri: str,
    credentials_path: Union[str, Path] = DEFAULT_CREDENTIALS_PATH,
    scopes: Optional[List[str]] = None,
) -> Flow:
    """Build Flow for OAuth2 web flow (redirect). Use for 'Connect Gmail' in browser."""
    scopes = scopes or SCOPES
    return Flow.from_client_secrets_file(
        str(credentials_path),
        scopes=scopes,
        redirect_uri=redirect_uri,
    )


def credentials_from_token_response(flow: Flow, code: str) -> Credentials:
    """Exchange authorization code for credentials. Call after redirect from Google."""
    flow.fetch_token(code=code)
    return flow.credentials


def credentials_to_dict(creds: Credentials) -> dict:
    """Serialize credentials for storage (e.g. session or file)."""
    return json.loads(creds.to_json())


def credentials_from_dict(data: dict) -> Credentials:
    """Load Credentials from a dict (e.g. from session or file)."""
    return Credentials.from_authorized_user_info(data, SCOPES)


def get_gmail_service_from_credentials(creds: Credentials):
    """Build Gmail API service from Credentials (e.g. from web flow)."""
    if creds.expired and creds.refresh_token:
        creds.refresh(Request())
    return build("gmail", "v1", credentials=creds)


def get_gmail_service(
    credentials_path: Union[str, Path] = DEFAULT_CREDENTIALS_PATH,
    token_path: Union[str, Path] = DEFAULT_TOKEN_PATH,
    scopes: Optional[List[str]] = None,
):
    """
    Authenticate with Gmail and return a service object.
    On first run, opens a browser for OAuth consent.
    """
    creds = None
    token_path = Path(token_path)
    credentials_path = Path(credentials_path)
    scopes = scopes or SCOPES

    if token_path.exists():
        creds = Credentials.from_authorized_user_file(str(token_path), scopes)

    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not credentials_path.exists():
                raise FileNotFoundError(
                    f"Credentials file not found: {credentials_path}. "
                    "Download OAuth client credentials from Google Cloud Console "
                    "(APIs & Services > Credentials > Create OAuth 2.0 Client ID, "
                    "Desktop app) and save as credentials.json in this directory."
                )
            flow = InstalledAppFlow.from_client_secrets_file(
                str(credentials_path), scopes
            )
            creds = flow.run_local_server(port=0)
        with open(token_path, "w") as f:
            f.write(creds.to_json())

    return build("gmail", "v1", credentials=creds)
