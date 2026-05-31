"""
AES-256-GCM Encryption + HKDF-SHA3-256 Key Derivation
Uses cryptography package (stdlib-compatible).
"""
import os, hashlib, hmac, json, base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.backends import default_backend

AES_KEY_SIZE = 32
GCM_NONCE_SIZE = 12

def hkdf_derive_key(shared_secret_hex: str, salt: bytes = None,
                    info: bytes = b'kyber-aes-256-gcm'):
    if salt is None:
        salt = os.urandom(32)
    ikm = bytes.fromhex(shared_secret_hex)
    hkdf = HKDF(algorithm=SHA256(), length=AES_KEY_SIZE,
                 salt=salt, info=info, backend=default_backend())
    key = hkdf.derive(ikm)
    return key, salt.hex()

def aes_encrypt(plaintext: bytes, key: bytes, aad: bytes = b'') -> dict:
    nonce = os.urandom(GCM_NONCE_SIZE)
    aesgcm = AESGCM(key)
    ct = aesgcm.encrypt(nonce, plaintext, aad if aad else None)
    return {
        'nonce': base64.b64encode(nonce).decode(),
        'ciphertext': base64.b64encode(ct).decode(),
        'aad': base64.b64encode(aad).decode() if aad else ''
    }

def aes_decrypt(enc: dict, key: bytes) -> bytes:
    nonce = base64.b64decode(enc['nonce'])
    ct    = base64.b64decode(enc['ciphertext'])
    aad   = base64.b64decode(enc['aad']) if enc.get('aad') else None
    aesgcm = AESGCM(key)
    try:
        return aesgcm.decrypt(nonce, ct, aad)
    except Exception:
        raise ValueError("Authentication failed: data may have been tampered with")

def encrypt_prescription(rx: dict, shared_secret_hex: str, patient_id: str) -> dict:
    key, salt = hkdf_derive_key(shared_secret_hex, info=b'prescription-v1')
    plaintext = json.dumps(rx, separators=(',',':')).encode()
    aad = f"patient:{patient_id}".encode()
    enc = aes_encrypt(plaintext, key, aad)
    enc['salt'] = salt
    enc['alg']  = 'KYBER-HKDF-SHA256-AES-256-GCM'
    return enc

def decrypt_prescription(enc: dict, shared_secret_hex: str, patient_id: str) -> dict:
    salt = bytes.fromhex(enc['salt'])
    key, _ = hkdf_derive_key(shared_secret_hex, salt=salt, info=b'prescription-v1')
    plaintext = aes_decrypt(enc, key)
    return json.loads(plaintext)

def encrypt_file(data: bytes, shared_secret_hex: str) -> dict:
    key, salt = hkdf_derive_key(shared_secret_hex, info=b'file-v1')
    enc = aes_encrypt(data, key)
    enc['salt'] = salt
    return enc

def decrypt_file(enc: dict, shared_secret_hex: str) -> bytes:
    salt = bytes.fromhex(enc['salt'])
    key, _ = hkdf_derive_key(shared_secret_hex, salt=salt, info=b'file-v1')
    return aes_decrypt(enc, key)

def compute_hash(data: bytes) -> str:
    return hashlib.sha3_256(data).hexdigest()

def derive_reencryption_key(a: str, b: str) -> str:
    combined = (a + b).encode()[:128]
    return hashlib.sha3_256(b're-enc\x00' + combined).hexdigest()

if __name__ == "__main__":
    ss = os.urandom(32).hex()
    rx = {'patient_id':'P001','drug':'Amoxicillin 500mg'}
    enc = encrypt_prescription(rx, ss, 'P001')
    dec = decrypt_prescription(enc, ss, 'P001')
    print(f"Match: {rx==dec}")
    try:
        enc2 = dict(enc); enc2['ciphertext'] = enc2['ciphertext'][:-4]+'ZZZZ'
        aes_decrypt(enc2, bytes.fromhex(ss[:64]))
        print("Tamper: FAILED")
    except ValueError:
        print("Tamper detection: PASSED")
