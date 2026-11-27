"""DataLens Google Drive storage helpers.

Uses the OAuth token created by drive_setup_test.py. Local evidence and the
SQLite database are never deleted by this module.
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from typing import Any

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload, MediaIoBaseUpload

BASE_DIR = Path(__file__).resolve().parent
SECRETS_DIR = BASE_DIR / "secrets"
TOKEN_FILE = SECRETS_DIR / "token.json"
SCOPES = ["https://www.googleapis.com/auth/drive.file"]

ROOT_FOLDER = "DataLens"
EVIDENCE_FOLDER = "Evidence"
CUSTODY_FOLDER = "Chain_of_Custody"


def _credentials() -> Credentials:
    if not TOKEN_FILE.is_file():
        raise RuntimeError(
            "Google Drive is not authorized. Run drive_setup_test.py first."
        )
    credentials = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)
    if credentials.expired and credentials.refresh_token:
        credentials.refresh(Request())
        TOKEN_FILE.write_text(credentials.to_json(), encoding="utf-8")
    if not credentials.valid:
        raise RuntimeError(
            "Google Drive authorization expired. Run drive_setup_test.py again."
        )
    return credentials


def _service():
    return build("drive", "v3", credentials=_credentials(), cache_discovery=False)


def _find_or_create_folder(service, name: str, parent_id: str | None = None) -> str:
    safe_name = name.replace("\\", "\\\\").replace("'", "\\'")
    query = (
        "mimeType = 'application/vnd.google-apps.folder' "
        f"and name = '{safe_name}' and trashed = false"
    )
    if parent_id:
        query += f" and '{parent_id}' in parents"

    response = service.files().list(
        q=query, spaces="drive", fields="files(id,name)", pageSize=100
    ).execute()
    folders = response.get("files", [])
    if folders:
        return folders[0]["id"]

    metadata: dict[str, Any] = {
        "name": name,
        "mimeType": "application/vnd.google-apps.folder",
    }
    if parent_id:
        metadata["parents"] = [parent_id]

    created = service.files().create(body=metadata, fields="id,name").execute()
    return created["id"]


def get_folder_ids() -> dict[str, str]:
    service = _service()
    root_id = _find_or_create_folder(service, ROOT_FOLDER)
    evidence_id = _find_or_create_folder(service, EVIDENCE_FOLDER, root_id)
    custody_id = _find_or_create_folder(service, CUSTODY_FOLDER, root_id)
    return {"root": root_id, "evidence": evidence_id, "custody": custody_id}


def sha256_file(path: str | Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def upload_file(
    local_path: str | Path,
    *,
    folder: str,
    remote_name: str | None = None,
    description: str = "",
) -> dict[str, Any]:
    path = Path(local_path).resolve(strict=True)
    if not path.is_file():
        raise ValueError("Only regular files can be uploaded.")
    if folder not in {"evidence", "custody"}:
        raise ValueError("Unsupported DataLens Drive folder.")

    folders = get_folder_ids()
    file_hash = sha256_file(path)
    service = _service()
    metadata = {
        "name": remote_name or path.name,
        "parents": [folders[folder]],
        "description": f"{description}\nDataLens SHA-256: {file_hash}".strip(),
    }
    media = MediaFileUpload(
        str(path), mimetype="application/octet-stream", resumable=True
    )
    uploaded = service.files().create(
        body=metadata,
        media_body=media,
        fields="id,name,mimeType,size,webViewLink,createdTime",
    ).execute()

    return {
        "id": uploaded["id"],
        "name": uploaded.get("name", path.name),
        "size_bytes": int(uploaded.get("size") or path.stat().st_size),
        "sha256": file_hash,
        "web_view_link": uploaded.get("webViewLink"),
        "created_time": uploaded.get("createdTime"),
        "folder": folder,
    }


def upload_json(
    payload: dict[str, Any] | list[Any],
    *,
    folder: str,
    remote_name: str,
    description: str = "",
) -> dict[str, Any]:
    if folder not in {"evidence", "custody"}:
        raise ValueError("Unsupported DataLens Drive folder.")

    content = json.dumps(
        payload, ensure_ascii=False, sort_keys=True, indent=2, default=str
    ).encode("utf-8")
    folders = get_folder_ids()
    service = _service()
    metadata = {
        "name": remote_name,
        "mimeType": "application/json",
        "parents": [folders[folder]],
        "description": description,
    }
    media = MediaIoBaseUpload(
        io.BytesIO(content), mimetype="application/json", resumable=False
    )
    uploaded = service.files().create(
        body=metadata,
        media_body=media,
        fields="id,name,size,webViewLink,createdTime",
    ).execute()

    return {
        "id": uploaded["id"],
        "name": uploaded.get("name", remote_name),
        "size_bytes": int(uploaded.get("size") or len(content)),
        "sha256": hashlib.sha256(content).hexdigest(),
        "web_view_link": uploaded.get("webViewLink"),
        "created_time": uploaded.get("createdTime"),
        "folder": folder,
    }


def get_storage_usage() -> dict[str, int]:
    """Return bytes stored in DataLens-managed Evidence and custody folders."""
    folders = get_folder_ids()
    service = _service()
    totals = {"evidence_bytes": 0, "custody_bytes": 0, "total_bytes": 0}

    for key in ("evidence", "custody"):
        page_token = None
        total = 0
        while True:
            response = service.files().list(
                q=f"'{folders[key]}' in parents and trashed = false",
                spaces="drive",
                fields="nextPageToken,files(id,size,mimeType)",
                pageSize=1000,
                pageToken=page_token,
            ).execute()
            for item in response.get("files", []):
                if item.get("mimeType") != "application/vnd.google-apps.folder":
                    total += int(item.get("size") or 0)
            page_token = response.get("nextPageToken")
            if not page_token:
                break
        totals[f"{key}_bytes"] = total
        totals["total_bytes"] += total

    return totals
