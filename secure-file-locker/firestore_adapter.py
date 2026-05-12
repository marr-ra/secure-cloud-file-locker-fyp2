import os
from typing import Optional, Dict, Any, List, cast
from firebase_admin import credentials, firestore, initialize_app, storage
from google.cloud.firestore_v1 import DocumentSnapshot
from datetime import datetime


# ---------- FIREBASE INIT ----------
if not os.path.exists("firebase_key.json"):
    raise RuntimeError("firebase_key.json not found")

cred = credentials.Certificate("firebase_key.json")

initialize_app(cred, {
    "storageBucket": "cloud-file-locker-fyp.firebasestorage.app"
})


# ---------- FIRESTORE ADAPTER ----------
class FirestoreAdapter:
    def __init__(self):
        self.db = firestore.client()
        self.bucket = storage.bucket()

    # =========================================================================
    # CLOUD FILE STORAGE
    # =========================================================================

    def upload_encrypted_file(self, username: str, filename: str, encrypted_bytes: bytes) -> str:
        """Upload encrypted file bytes to Firebase Storage"""
        storage_path = f"users/{username}/{filename}.enc"
        blob = self.bucket.blob(storage_path)
        blob.upload_from_string(
            encrypted_bytes,
            content_type="application/octet-stream"
        )
        return storage_path

    def download_encrypted_file(self, storage_path: str) -> bytes:
        """Download encrypted bytes from Firebase Storage"""
        blob = self.bucket.blob(storage_path)
        return blob.download_as_bytes()

    def delete_storage_file(self, storage_path: str) -> None:
        """Delete a file from Firebase Storage"""
        blob = self.bucket.blob(storage_path)
        if blob.exists():
            blob.delete()

    # =========================================================================
    # USERS
    # =========================================================================

    def get_user(self, username: str) -> Optional[Dict[str, Any]]:
        """Get user by username"""
        doc = cast(
            DocumentSnapshot,
            self.db.collection("users").document(username).get()
        )
        if not doc.exists:
            return None
        data = doc.to_dict()
        if data is None:
            return None
        return {"username": username, **data}

    def add_user(self, username: str, password: str, role: str = "user", pin: str = "") -> None:
        """
        Add a new user with bcrypt hashed password and 2FA PIN.
        PIN is stored as plain text for FYP simplicity.
        In production, PIN should also be hashed.
        """
        self.db.collection("users").document(username).set({
            "username": username,
            "password": password,   # bcrypt hash
            "role": role,
            "pin": pin              # 4-digit 2FA PIN
        })

    # =========================================================================
    # FILES
    # =========================================================================

    def add_file(self, file_data: Dict[str, Any]) -> None:
        """Add a new file metadata record to Firestore"""
        self.db.collection("files").add(file_data)

    def get_file(self, file_id: str) -> Optional[Dict[str, Any]]:
        """Get a specific file metadata by Firestore document ID"""
        doc = cast(
            DocumentSnapshot,
            self.db.collection("files").document(file_id).get()
        )
        if not doc.exists:
            return None
        data = doc.to_dict()
        if data is None:
            return None
        return {"id": doc.id, **data}

    def get_user_files(self, username: str) -> List[Dict[str, Any]]:
        """Get all file metadata records owned by a specific user"""
        docs = (
            self.db.collection("files")
            .where("owner", "==", username)
            .stream()
        )
        results: List[Dict[str, Any]] = []
        for doc in docs:
            data = doc.to_dict()
            if data is not None:
                results.append({"id": doc.id, **data})
        return results

    def get_all_files(self) -> List[Dict[str, Any]]:
        """Get all file metadata records (admin only)"""
        docs = self.db.collection("files").stream()
        results: List[Dict[str, Any]] = []
        for doc in docs:
            data = doc.to_dict()
            if data is not None:
                results.append({"id": doc.id, **data})
        return results

    def delete_file(self, file_id: str) -> None:
        """Delete a file metadata record from Firestore"""
        self.db.collection("files").document(file_id).delete()

    # =========================================================================
    # AUDIT LOGS
    # =========================================================================

    def add_audit_log(self, log_data: Dict[str, Any]) -> None:
        """Add an audit log entry"""
        self.db.collection("audit_logs").add(log_data)

    def get_all_audit_logs(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get all audit logs ordered by most recent (admin only)"""
        docs = (
            self.db.collection("audit_logs")
            .order_by("timestamp", direction=firestore.Query.DESCENDING)  # pyright: ignore[reportAttributeAccessIssue]
            .limit(limit)
            .stream()
        )
        results: List[Dict[str, Any]] = []
        for doc in docs:
            data = doc.to_dict()
            if data is not None:
                results.append({"id": doc.id, **data})
        return results

    def get_user_audit_logs(self, username: str, limit: int = 50) -> List[Dict[str, Any]]:
        """Get audit logs for a specific user"""
        docs = (
            self.db.collection("audit_logs")
            .where("username", "==", username)
            .order_by("timestamp", direction=firestore.Query.DESCENDING)  # pyright: ignore[reportAttributeAccessIssue]
            .limit(limit)
            .stream()
        )
        results: List[Dict[str, Any]] = []
        for doc in docs:
            data = doc.to_dict()
            if data is not None:
                results.append({"id": doc.id, **data})
        return results