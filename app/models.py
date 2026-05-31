"""
Application models — SQLite + private key storage.

Key encryption strategy (v3 — no password dependency):
  Private keys are encrypted with: AESGCM( scrypt(APP_SECRET + user_id) )
  The user's login password is NOT used to encrypt private keys.
  This means:
    - Keys survive password changes
    - Keys are never lost due to session _pw being missing
    - Keys are still protected by APP_SECRET (server secret)
  The login password is used ONLY to authenticate the user (password hash check).
"""
import sqlite3, json, os, hashlib, uuid, base64
import time as _time
from pathlib import Path
from typing import Optional
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

DB_PATH    = Path(__file__).parent.parent / "data" / "quantum_emr.db"
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

# This secret protects private keys on disk. Never change it after first run.
LEGACY_APP_SECRET = 'quantum-emr-fixed-secret-v3'
APP_SECRET_FILE   = Path(__file__).parent.parent / "data" / "app_secret.txt"


def _load_primary_app_secret() -> str:
    """
    Resolve and persist the primary APP_SECRET used for new encryption.
    Priority:
      1) app_secret.txt (stable across restarts)
      2) APP_SECRET environment variable
      3) legacy hardcoded default
    """
    APP_SECRET_FILE.parent.mkdir(parents=True, exist_ok=True)
    if APP_SECRET_FILE.exists():
        secret = APP_SECRET_FILE.read_text(encoding='utf-8').strip()
        if secret:
            return secret
    secret = os.environ.get('APP_SECRET', '').strip() or LEGACY_APP_SECRET
    APP_SECRET_FILE.write_text(secret, encoding='utf-8')
    return secret


def _all_app_secret_candidates() -> list:
    """
    Candidate secrets used for decryption compatibility.
    Includes persisted/file secret, current env secret, and legacy default.
    """
    candidates = []
    file_secret = ''
    if APP_SECRET_FILE.exists():
        file_secret = APP_SECRET_FILE.read_text(encoding='utf-8').strip()
    env_secret = os.environ.get('APP_SECRET', '').strip()
    for s in (file_secret, env_secret, LEGACY_APP_SECRET):
        if s and s not in candidates:
            candidates.append(s)
    return candidates


APP_SECRET = _load_primary_app_secret()


def _get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with _get_db() as c:
        c.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                user_id                TEXT PRIMARY KEY,
                name                   TEXT NOT NULL,
                email                  TEXT UNIQUE NOT NULL,
                password_hash          TEXT NOT NULL,
                role                   TEXT NOT NULL,
                kyber_public_key       TEXT,
                kyber_private_key_enc  TEXT,
                falcon_verify_key      TEXT,
                falcon_signing_key_enc TEXT,
                wallet_address         TEXT,
                created_at             INTEGER NOT NULL,
                active                 INTEGER DEFAULT 1
            );
            CREATE TABLE IF NOT EXISTS key_exchange_cache (
                exchange_id       TEXT PRIMARY KEY,
                patient_id        TEXT NOT NULL,
                doctor_id         TEXT NOT NULL,
                kyber_ciphertext  TEXT NOT NULL,
                shared_secret_enc TEXT NOT NULL,
                created_at        INTEGER NOT NULL,
                expires_at        INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notifications (
                notif_id   TEXT PRIMARY KEY,
                user_id    TEXT NOT NULL,
                message    TEXT NOT NULL,
                read       INTEGER DEFAULT 0,
                created_at INTEGER NOT NULL
            );
        """)
    print(f"[DB] Ready at {DB_PATH}")


# ── Key encryption (server-side, no password needed) ──────────────────────────

def _derive_key(user_id: str, app_secret: str = None) -> bytes:
    """Derive a 32-byte AES key from app_secret + user_id using scrypt."""
    secret = app_secret or APP_SECRET
    salt = hashlib.sha256((secret + user_id).encode()).digest()
    kdf  = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1,
                  backend=default_backend())
    return kdf.derive((secret + user_id).encode())


def _encrypt_private_key(key_b64: str, user_id: str) -> str:
    """Encrypt a private key using server-derived key (no password needed)."""
    nonce   = os.urandom(12)
    enc_key = _derive_key(user_id)
    ct      = AESGCM(enc_key).encrypt(nonce, key_b64.encode(), None)
    return json.dumps({
        'v':     3,
        'nonce': base64.b64encode(nonce).decode(),
        'ct':    base64.b64encode(ct).decode()
    })


def _decrypt_private_key(enc_json: str, user_id: str) -> str:
    """
    Decrypt a private key using server-derived key.
    Tries compatibility secrets to recover older encrypted records.
    """
    d     = json.loads(enc_json)
    nonce = base64.b64decode(d['nonce'])
    ct    = base64.b64decode(d['ct'])
    last_error = None
    for secret in _all_app_secret_candidates():
        try:
            enc_key = _derive_key(user_id, app_secret=secret)
            return AESGCM(enc_key).decrypt(nonce, ct, None).decode()
        except Exception as e:
            last_error = e
    raise ValueError(f"Private key decryption failed with all known APP_SECRET values: {last_error}")


# ── Password hashing (login auth only) ────────────────────────────────────────

def _scrypt_pw(password: str, salt: bytes) -> bytes:
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1,
                 backend=default_backend())
    return kdf.derive(password.encode())


def _hash_password(password: str, salt: bytes = None):
    if salt is None:
        salt = os.urandom(32)
    dk = _scrypt_pw(password, salt)
    return dk.hex(), salt.hex()


# ── Shared secret encryption (for key exchange cache) ─────────────────────────

def _encrypt_secret(secret: str, doctor_id: str) -> str:
    """Encrypt shared secret using doctor's server-derived key."""
    nonce   = os.urandom(12)
    enc_key = _derive_key(doctor_id)
    ct      = AESGCM(enc_key).encrypt(nonce, secret.encode(), None)
    return json.dumps({
        'nonce': base64.b64encode(nonce).decode(),
        'ct':    base64.b64encode(ct).decode()
    })


def _decrypt_secret(enc_json: str, doctor_id: str) -> str:
    """Decrypt shared secret using doctor's server-derived key."""
    d       = json.loads(enc_json)
    enc_key = _derive_key(doctor_id)
    nonce   = base64.b64decode(d['nonce'])
    ct      = base64.b64decode(d['ct'])
    return AESGCM(enc_key).decrypt(nonce, ct, None).decode()


# ── UserModel ──────────────────────────────────────────────────────────────────

class UserModel:

    @staticmethod
    def create(name, email, password, role,
               kyber_pk, kyber_sk, falcon_vk, falcon_sk,
               wallet=None):
        uid = str(uuid.uuid4())
        pw_hash, pw_salt = _hash_password(password)

        if not wallet:
            wallet = "0x" + hashlib.sha3_256(uid.encode()).hexdigest()[:40]

        with _get_db() as c:
            c.execute("""
                INSERT INTO users
                (user_id, name, email, password_hash, role,
                 kyber_public_key, kyber_private_key_enc,
                 falcon_verify_key, falcon_signing_key_enc,
                 wallet_address, created_at)
                VALUES (?,?,?,?,?,?,?,?,?,?,?)
            """, (uid, name, email, pw_hash + ':' + pw_salt, role,
                  kyber_pk,
                  _encrypt_private_key(kyber_sk, uid),
                  falcon_vk,
                  _encrypt_private_key(falcon_sk, uid),
                  wallet, int(_time.time())))
        return UserModel.get_by_id(uid)

    @staticmethod
    def authenticate(email: str, password: str) -> Optional[dict]:
        with _get_db() as c:
            row = c.execute(
                "SELECT * FROM users WHERE email=? AND active=1", (email,)
            ).fetchone()
        if not row:
            return None
        pw_hash, pw_salt = row['password_hash'].split(':')
        check, _         = _hash_password(password, bytes.fromhex(pw_salt))
        return dict(row) if check == pw_hash else None

    @staticmethod
    def get_by_id(uid: str) -> Optional[dict]:
        with _get_db() as c:
            row = c.execute(
                "SELECT * FROM users WHERE user_id=?", (uid,)
            ).fetchone()
        return dict(row) if row else None

    @staticmethod
    def get_by_email(email: str) -> Optional[dict]:
        with _get_db() as c:
            row = c.execute(
                "SELECT * FROM users WHERE email=?", (email,)
            ).fetchone()
        return dict(row) if row else None

    @staticmethod
    def get_private_keys(uid: str, password: str = None) -> tuple:
        """
        Returns (kyber_sk, falcon_sk).
        Password is accepted for API compatibility but NOT required —
        keys are protected by APP_SECRET + user_id on the server.
        """
        user = UserModel.get_by_id(uid)
        if not user:
            raise ValueError("User not found.")
        try:
            kyber_sk  = _decrypt_private_key(
                user['kyber_private_key_enc'],  uid)
            falcon_sk = _decrypt_private_key(
                user['falcon_signing_key_enc'], uid)
            return kyber_sk, falcon_sk
        except Exception as e:
            raise ValueError(
                f"Could not load private key. "
                f"Please run python reset.py and start fresh. ({e})")

    @staticmethod
    def get_all_by_role(role: str) -> list:
        with _get_db() as c:
            rows = c.execute(
                "SELECT * FROM users WHERE role=? AND active=1", (role,)
            ).fetchall()
        return [dict(r) for r in rows]


# ── KeyExchangeCache ───────────────────────────────────────────────────────────

class KeyExchangeCache:

    @staticmethod
    def store(patient_id: str, doctor_id: str,
              kyber_ct: str, shared_secret: str,
              password: str = None, ttl: int = 7200) -> str:
        eid    = str(uuid.uuid4())
        ss_enc = _encrypt_secret(shared_secret, doctor_id)
        exp    = int(_time.time()) + ttl

        with _get_db() as c:
            c.execute("""
                INSERT INTO key_exchange_cache
                (exchange_id, patient_id, doctor_id, kyber_ciphertext,
                 shared_secret_enc, created_at, expires_at)
                VALUES (?,?,?,?,?,?,?)
            """, (eid, patient_id, doctor_id, kyber_ct,
                  ss_enc, int(_time.time()), exp))
        return eid

    @staticmethod
    def get_by_pair(patient_id: str, doctor_id: str,
                    password: str = None) -> Optional[dict]:
        with _get_db() as c:
            row = c.execute("""
                SELECT * FROM key_exchange_cache
                WHERE patient_id=? AND doctor_id=? AND expires_at>?
                ORDER BY created_at DESC LIMIT 1
            """, (patient_id, doctor_id, int(_time.time()))).fetchone()
        if not row:
            return None
        try:
            ss = _decrypt_secret(row['shared_secret_enc'], doctor_id)
        except Exception:
            return None
        return {
            'exchange_id':      row['exchange_id'],
            'kyber_ciphertext': row['kyber_ciphertext'],
            'shared_secret':    ss
        }


# ── NotificationModel ──────────────────────────────────────────────────────────

class NotificationModel:

    @staticmethod
    def create(uid: str, message: str):
        nid = str(uuid.uuid4())
        with _get_db() as c:
            c.execute(
                "INSERT INTO notifications "
                "(notif_id, user_id, message, created_at) VALUES (?,?,?,?)",
                (nid, uid, message, int(_time.time())))

    @staticmethod
    def get_unread(uid: str) -> list:
        with _get_db() as c:
            rows = c.execute("""
                SELECT * FROM notifications
                WHERE user_id=? AND read=0
                ORDER BY created_at DESC LIMIT 20
            """, (uid,)).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def mark_read(nid: str):
        with _get_db() as c:
            c.execute(
                "UPDATE notifications SET read=1 WHERE notif_id=?", (nid,))
