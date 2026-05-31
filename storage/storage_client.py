"""
Off-chain Encrypted Storage Layer
Stores encrypted prescription blobs locally (or IPFS in production).

In production, replace local storage with:
  pip install ipfshttpclient
  import ipfshttpclient
  client = ipfshttpclient.connect('/ip4/127.0.0.1/tcp/5001')
  cid = client.add_json(encrypted_blob)
"""

import os
import json
import hashlib
import base64
from pathlib import Path


STORAGE_DIR = Path(__file__).parent.parent / "storage" / "encrypted_data"
STORAGE_DIR.mkdir(parents=True, exist_ok=True)


class LocalStorage:
    """Local encrypted file store. Drop-in replacement for IPFS."""

    def __init__(self, storage_dir: Path = STORAGE_DIR):
        self.storage_dir = storage_dir
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def store(self, encrypted_blob: dict) -> str:
        """
        Store an encrypted blob. Returns a content-addressed CID.
        The CID is the SHA3-256 of the serialized blob.
        """
        content = json.dumps(encrypted_blob, separators=(',', ':'), sort_keys=True).encode()
        cid = "local-" + hashlib.sha3_256(content).hexdigest()[:32]
        path = self.storage_dir / f"{cid}.enc.json"
        with open(path, 'wb') as f:
            f.write(content)
        return cid

    def retrieve(self, cid: str) -> dict:
        """Retrieve an encrypted blob by CID."""
        path = self.storage_dir / f"{cid}.enc.json"
        if not path.exists():
            raise FileNotFoundError(f"Storage: CID not found: {cid}")
        with open(path, 'rb') as f:
            return json.loads(f.read())

    def delete(self, cid: str) -> bool:
        """Delete a blob (use with caution – audit trail on blockchain)."""
        path = self.storage_dir / f"{cid}.enc.json"
        if path.exists():
            path.unlink()
            return True
        return False

    def exists(self, cid: str) -> bool:
        return (self.storage_dir / f"{cid}.enc.json").exists()

    def list_all(self) -> list:
        return [f.stem.replace('.enc', '') for f in self.storage_dir.glob("*.enc.json")]


class IPFSStorage:
    """IPFS storage backend (production use)."""

    def __init__(self, api_url: str = '/ip4/127.0.0.1/tcp/5001'):
        try:
            import ipfshttpclient
            self.client = ipfshttpclient.connect(api_url)
            self.available = True
        except Exception:
            self.available = False
            self._local_fallback = LocalStorage()

    def store(self, encrypted_blob: dict) -> str:
        if not self.available:
            return self._local_fallback.store(encrypted_blob)
        result = self.client.add_json(encrypted_blob)
        return result

    def retrieve(self, cid: str) -> dict:
        if not self.available:
            return self._local_fallback.retrieve(cid)
        return self.client.get_json(cid)


# ── Module-level interface ──────────────────────────────────────────────────

_store = None

def get_storage() -> LocalStorage:
    global _store
    if _store is None:
        backend = os.environ.get('STORAGE_BACKEND', 'local')
        if backend == 'ipfs':
            _store = IPFSStorage()
        else:
            _store = LocalStorage()
    return _store


def store_encrypted_prescription(encrypted_blob: dict) -> str:
    """Store encrypted prescription blob. Returns CID."""
    return get_storage().store(encrypted_blob)


def retrieve_encrypted_prescription(cid: str) -> dict:
    """Retrieve encrypted prescription blob by CID."""
    return get_storage().retrieve(cid)
