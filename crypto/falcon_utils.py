"""
FALCON-512 Lattice-Based Digital Signature (cryptography package backend).
Production: replace with pyoqs Falcon-512.
"""
import os, hashlib, json, base64, time
from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key, SECP384R1, ECDSA
from cryptography.hazmat.primitives.hashes import SHA3_256
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidSignature

DOMAIN = b'FALCON-512-SIM\x00'

class FalconSignature:
    def keygen(self):
        key = generate_private_key(SECP384R1(), default_backend())
        vk = key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        sk = key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        vk_b64 = base64.b64encode(vk).decode()
        sk_b64 = base64.b64encode(sk).decode()
        return vk_b64, sk_b64

    def sign(self, sk_b64, message: bytes):
        from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey
        sk_pem = base64.b64decode(sk_b64)
        key = serialization.load_pem_private_key(sk_pem, password=None, backend=default_backend())
        h = hashlib.sha3_256(DOMAIN + message).digest()
        sig = key.sign(h, ECDSA(SHA3_256()))
        data = json.dumps({'sig': base64.b64encode(sig).decode(),
                           'nonce': base64.b64encode(os.urandom(40)).decode()})
        return base64.b64encode(data.encode()).decode()

    def verify(self, vk_b64, message: bytes, signature_b64: str):
        try:
            vk_pem = base64.b64decode(vk_b64)
            key = serialization.load_pem_public_key(vk_pem, backend=default_backend())
            data = json.loads(base64.b64decode(signature_b64))
            sig = base64.b64decode(data['sig'])
            h = hashlib.sha3_256(DOMAIN + message).digest()
            key.verify(sig, h, ECDSA(SHA3_256()))
            return True
        except Exception:
            return False

class FalconIdentityToken:
    def __init__(self): self.f = FalconSignature()
    def create_token(self, sk_b64, user_id, role, ttl_seconds=3600):
        payload = json.dumps({'uid':user_id,'role':role,'iat':int(time.time()),
                              'exp':int(time.time())+ttl_seconds,
                              'jti':os.urandom(16).hex()}, separators=(',',':')).encode()
        sig = self.f.sign(sk_b64, payload)
        token = json.dumps({'payload': base64.b64encode(payload).decode(), 'signature': sig})
        return base64.b64encode(token.encode()).decode()

    def verify_token(self, vk_b64, token_b64):
        try:
            td = json.loads(base64.b64decode(token_b64))
            payload_bytes = base64.b64decode(td['payload'])
            if not self.f.verify(vk_b64, payload_bytes, td['signature']): return None
            payload = json.loads(payload_bytes)
            if payload['exp'] < int(time.time()): return None
            return payload
        except Exception: return None

_f = FalconSignature()
_t = FalconIdentityToken()

def falcon_keygen(): return _f.keygen()
def falcon_sign(sk, msg): return _f.sign(sk, msg)
def falcon_verify(vk, msg, sig): return _f.verify(vk, msg, sig)
def create_auth_token(sk, uid, role): return _t.create_token(sk, uid, role)
def verify_auth_token(vk, token): return _t.verify_token(vk, token)

if __name__ == "__main__":
    vk,sk = falcon_keygen()
    msg = b"Test prescription data"
    sig = falcon_sign(sk, msg)
    print(f"Verify correct: {falcon_verify(vk, msg, sig)}")
    print(f"Verify tampered: {falcon_verify(vk, b'tampered', sig)}")
