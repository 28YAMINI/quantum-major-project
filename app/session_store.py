"""
Server-side session store.
Saves session data (including _pw) to a JSON file on disk.
This avoids the Flask cookie size limit and ensures _pw is never lost.
"""
import os, json, time, uuid, hashlib
from pathlib import Path

SESSION_DIR = Path(__file__).parent.parent / "data" / "sessions"
SESSION_DIR.mkdir(parents=True, exist_ok=True)
SESSION_TTL = 8 * 3600  # 8 hours


def _path(sid: str) -> Path:
    return SESSION_DIR / f"{sid}.json"


def save_session(sid: str, data: dict):
    payload = {'data': data, 'expires': int(time.time()) + SESSION_TTL}
    with open(_path(sid), 'w') as f:
        json.dump(payload, f)


def load_session(sid: str) -> dict:
    p = _path(sid)
    if not p.exists():
        return {}
    try:
        with open(p) as f:
            payload = json.load(f)
        if payload.get('expires', 0) < int(time.time()):
            p.unlink(missing_ok=True)
            return {}
        return payload.get('data', {})
    except Exception:
        return {}


def delete_session(sid: str):
    _path(sid).unlink(missing_ok=True)


def new_sid() -> str:
    return hashlib.sha256(os.urandom(32)).hexdigest()


def cleanup_expired():
    """Remove old session files."""
    now = int(time.time())
    for f in SESSION_DIR.glob("*.json"):
        try:
            with open(f) as fp:
                payload = json.load(fp)
            if payload.get('expires', 0) < now:
                f.unlink(missing_ok=True)
        except Exception:
            f.unlink(missing_ok=True)
