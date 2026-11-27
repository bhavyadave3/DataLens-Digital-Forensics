"""
DataLens Google Drive connection setup test.

Creates (or reuses) a private "DataLens" folder in the signed-in user's
Google Drive. It does not upload, move, or delete any forensic evidence.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

BASE_DIR = Path(__file__).resolve().parent
SECRETS_DIR = BASE_DIR / "secrets"
CLIENT_SECRET_FILE = SECRETS_DIR / "client_secret.json"
TOKEN_FILE = SECRETS_DIR / "token.json"
DRIVE_FOLDER_NAME = "DataLens"

# Restricted to files/folders created or explicitly opened by this application.
SCOPES = ["https://www.googleapis.com/auth/drive.file"]


def get_credentials() -> Credentials:
    if not CLIENT_SECRET_FILE.is_file():
        raise FileNotFoundError(
            f"OAuth file not found: {CLIENT_SECRET_FILE}\n"
            "Place the downloaded Google OAuth JSON at "
            "DataLens/secrets/client_secret.json."
        )

    # Validate the file without printing or exposing its contents.
    try:
        data = json.loads(CLIENT_SECRET_FILE.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise RuntimeError("The OAuth JSON file is unreadable or invalid.") from exc

    if "installed" not in data:
        raise RuntimeError(
            "The OAuth JSON does not look like a Desktop app client. "
            "Download the Desktop app OAuth client JSON from Google Cloud."
        )

    credentials = None
    if TOKEN_FILE.is_file():
        try:
            credentials = Credentials.from_authorized_user_file(
                str(TOKEN_FILE), SCOPES
            )
        except (ValueError, OSError):
            credentials = None

    if credentials and credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())

    if not credentials or not credentials.valid:
        flow = InstalledAppFlow.from_client_secrets_file(
            str(CLIENT_SECRET_FILE), SCOPES
        )
        credentials = flow.run_local_server(
            host="localhost", port=0, open_browser=True, access_type="offline",
            prompt="consent"
        )

    SECRETS_DIR.mkdir(parents=True, exist_ok=True)
    TOKEN_FILE.write_text(credentials.to_json(), encoding="utf-8")
    try:
        TOKEN_FILE.chmod(0o600)
    except OSError:
        pass

    return credentials


def get_or_create_datalens_folder(service) -> str:
    safe_name = DRIVE_FOLDER_NAME.replace("'", r"\'")
    query = (
        "mimeType = 'application/vnd.google-apps.folder' "
        f"and name = '{safe_name}' and trashed = false"
    )
    response = service.files().list(
        q=query,
        spaces="drive",
        fields="files(id,name,mimeType)",
        pageSize=100,
    ).execute()

    folders = response.get("files", [])
    if folders:
        return folders[0]["id"]

    metadata = {
        "name": DRIVE_FOLDER_NAME,
        "mimeType": "application/vnd.google-apps.folder",
    }
    created = service.files().create(
        body=metadata,
        fields="id,name,mimeType",
    ).execute()
    return created["id"]


def main() -> int:
    try:
        credentials = get_credentials()
        service = build("drive", "v3", credentials=credentials, cache_discovery=False)
        folder_id = get_or_create_datalens_folder(service)

        # A minimal metadata request confirms the folder is reachable.
        folder = service.files().get(
            fileId=folder_id,
            fields="id,name,mimeType,webViewLink",
        ).execute()

        print("\nSUCCESS: DataLens connected to Google Drive.")
        print(f"Drive folder: {folder.get('name', DRIVE_FOLDER_NAME)}")
        print(f"Folder ID: {folder['id']}")
        print("OAuth token saved locally in secrets/token.json.")
        print("No forensic evidence was uploaded, moved, or deleted.")
        return 0

    except FileNotFoundError as exc:
        print(f"\nSETUP ERROR: {exc}")
        return 1
    except HttpError as exc:
        print("\nGOOGLE DRIVE API ERROR.")
        print("Check that Google Drive API is enabled and OAuth consent is configured.")
        print(f"Google response: {exc}")
        return 1
    except Exception as exc:
        print(f"\nCONNECTION FAILED: {type(exc).__name__}: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
