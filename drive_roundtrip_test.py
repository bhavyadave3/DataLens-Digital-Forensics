"""
Safe Google Drive round-trip test for DataLens.

Uploads a small temporary verification file into the DataLens Drive folder,
downloads it, verifies SHA-256, then deletes only that temporary test object.
No existing evidence, reports, or database files are touched.
"""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload, MediaIoBaseUpload

BASE_DIR = Path(__file__).resolve().parent
SECRETS_DIR = BASE_DIR / "secrets"
TOKEN_FILE = SECRETS_DIR / "token.json"
TEST_TEXT = (
    "DataLens Google Drive round-trip verification.\n"
    "This is a temporary test object, not forensic evidence.\n"
).encode("utf-8")


def load_credentials():
    if not TOKEN_FILE.is_file():
        raise FileNotFoundError(
            "OAuth token missing. Run drive_setup_test.py first."
        )
    creds = Credentials.from_authorized_user_file(
        str(TOKEN_FILE),
        ["https://www.googleapis.com/auth/drive.file"],
    )
    if creds.expired and creds.refresh_token:
        creds.refresh(Request())
        TOKEN_FILE.write_text(creds.to_json(), encoding="utf-8")
    if not creds.valid:
        raise RuntimeError("Google credentials are invalid. Re-run drive_setup_test.py.")
    return creds


def get_folder(service):
    result = service.files().list(
        q="name = 'DataLens' and mimeType = 'application/vnd.google-apps.folder' and trashed = false",
        spaces="drive",
        fields="files(id,name)",
        pageSize=100,
    ).execute()
    folders = result.get("files", [])
    if not folders:
        raise RuntimeError("DataLens folder not found in the authorized Google Drive.")
    return folders[0]["id"]


def main():
    service = build(
        "drive", "v3", credentials=load_credentials(), cache_discovery=False
    )
    folder_id = get_folder(service)
    expected_hash = hashlib.sha256(TEST_TEXT).hexdigest()
    created_id = None

    try:
        metadata = {
            "name": "DATALENS_TEMPORARY_DRIVE_TEST.txt",
            "mimeType": "text/plain",
            "parents": [folder_id],
            "description": "Temporary DataLens connectivity test; safe to delete.",
        }
        media = MediaIoBaseUpload(
            io.BytesIO(TEST_TEXT), mimetype="text/plain", resumable=False
        )
        created = service.files().create(
            body=metadata, media_body=media, fields="id,name,size"
        ).execute()
        created_id = created["id"]

        request = service.files().get_media(fileId=created_id)
        buffer = io.BytesIO()
        downloader = MediaIoBaseDownload(buffer, request)
        done = False
        while not done:
            _, done = downloader.next_chunk()

        downloaded = buffer.getvalue()
        actual_hash = hashlib.sha256(downloaded).hexdigest()

        if actual_hash != expected_hash:
            raise RuntimeError(
                "SHA-256 mismatch: cloud round-trip verification failed."
            )

        print("SUCCESS: Google Drive upload and download verified.")
        print(f"Temporary object: {created.get('name')}")
        print(f"Downloaded bytes: {len(downloaded)}")
        print(f"SHA-256: {actual_hash}")
        print("The temporary test object will now be deleted.")

    finally:
        if created_id:
            service.files().delete(fileId=created_id).execute()

    print("CLEANUP SUCCESS: Only the temporary test object was deleted.")
    print("Existing DataLens evidence, reports, and database were not touched.")


if __name__ == "__main__":
    main()
