"""QuantumEMR — Full Test Suite (19 tests)"""
import sys, os, json, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

def run(name, fn):
    try: fn(); print(f"  ✓  {name}"); return True
    except Exception as e: print(f"  ✗  {name}\n     {e}"); return False

# ── Kyber ─────────────────────────────────────────────────────────────────
def t_kyber_keygen():
    from crypto.kyber_utils import KyberKEM
    k=KyberKEM(); pk,sk=k.keygen()
    assert pk and sk and len(pk)>100

def t_kyber_enc_dec():
    from crypto.kyber_utils import KyberKEM
    k=KyberKEM(); pk,sk=k.keygen(); ct,ss1=k.encapsulate(pk); ss2=k.decapsulate(sk,ct)
    assert ss1==ss2, "shared secrets must match"

def t_kyber_wrong_key():
    from crypto.kyber_utils import KyberKEM
    k=KyberKEM(); pk,sk=k.keygen(); _,sk2=k.keygen()
    ct,ss1=k.encapsulate(pk); ss2=k.decapsulate(sk2,ct)
    assert ss1!=ss2, "different keys should give different secrets"

def t_kyber_api():
    from crypto.kyber_utils import kyber_keygen,kyber_encapsulate,kyber_decapsulate
    pk,sk=kyber_keygen(); ct,ss1=kyber_encapsulate(pk); ss2=kyber_decapsulate(sk,ct)
    assert ss1==ss2

# ── FALCON ────────────────────────────────────────────────────────────────
def t_falcon_keygen():
    from crypto.falcon_utils import FalconSignature
    vk,sk=FalconSignature().keygen(); assert vk and sk

def t_falcon_sign_verify():
    from crypto.falcon_utils import FalconSignature
    f=FalconSignature(); vk,sk=f.keygen()
    sig=f.sign(sk,b"test message"); assert f.verify(vk,b"test message",sig)

def t_falcon_tamper():
    from crypto.falcon_utils import FalconSignature
    f=FalconSignature(); vk,sk=f.keygen()
    sig=f.sign(sk,b"original"); assert not f.verify(vk,b"tampered",sig)

def t_falcon_wrong_key():
    from crypto.falcon_utils import FalconSignature
    f=FalconSignature(); vk,sk=f.keygen(); vk2,_=f.keygen()
    sig=f.sign(sk,b"msg"); assert not f.verify(vk2,b"msg",sig)

def t_falcon_token():
    from crypto.falcon_utils import FalconSignature,FalconIdentityToken
    vk,sk=FalconSignature().keygen(); t=FalconIdentityToken()
    token=t.create_token(sk,"uid-1","patient"); p=t.verify_token(vk,token)
    assert p and p['uid']=='uid-1' and p['role']=='patient'

# ── AES ───────────────────────────────────────────────────────────────────
def t_aes_enc_dec():
    from crypto.aes_utils import aes_encrypt,aes_decrypt
    key=os.urandom(32); pt=b"Sensitive medical data"
    assert aes_decrypt(aes_encrypt(pt,key),key)==pt

def t_aes_tamper():
    from crypto.aes_utils import aes_encrypt,aes_decrypt
    key=os.urandom(32); enc=aes_encrypt(b"data",key)
    enc['ciphertext']=enc['ciphertext'][:-4]+'XXXX'
    try: aes_decrypt(enc,key); assert False
    except ValueError: pass

def t_aes_aad():
    from crypto.aes_utils import aes_encrypt,aes_decrypt
    key=os.urandom(32); enc=aes_encrypt(b"data",key,b"patient:P001")
    import base64; enc['aad']=base64.b64encode(b"patient:P999").decode()
    try: aes_decrypt(enc,key); assert False
    except ValueError: pass

def t_hkdf():
    from crypto.aes_utils import hkdf_derive_key
    ss=os.urandom(32).hex(); k1,salt=hkdf_derive_key(ss)
    k2,_=hkdf_derive_key(ss,bytes.fromhex(salt)); assert k1==k2

# ── Prescription ──────────────────────────────────────────────────────────
def t_prescription():
    from crypto.aes_utils import encrypt_prescription,decrypt_prescription
    ss=os.urandom(32).hex()
    rx={'patient_id':'P001','diagnosis':'URTI','medications':[{'name':'Azithromycin','dose':'500mg','frequency':'OD','duration':'3 days'}],'notes':'','issued_at':int(time.time())}
    dec=decrypt_prescription(encrypt_prescription(rx,ss,'P001'),ss,'P001')
    assert dec['diagnosis']=='URTI'

def t_hybrid():
    from crypto.kyber_utils import kyber_keygen,kyber_encapsulate,kyber_decapsulate
    from crypto.aes_utils import encrypt_prescription,decrypt_prescription
    pk,sk=kyber_keygen(); ct,ss_enc=kyber_encapsulate(pk)
    rx={'patient_id':'P001','diagnosis':'Hypertension','medications':[],'notes':'','issued_at':int(time.time())}
    blob=encrypt_prescription(rx,ss_enc,'P001')
    ss_dec=kyber_decapsulate(sk,ct); assert ss_enc==ss_dec
    assert decrypt_prescription(blob,ss_dec,'P001')['diagnosis']=='Hypertension'

# ── Blockchain ────────────────────────────────────────────────────────────
def t_bc_register():
    from app.blockchain_client import LocalBlockchainSim
    import uuid
    s=LocalBlockchainSim()
    uid=str(uuid.uuid4())
    r=s.register_user(uid,'Dr T','doctor','pk','vk',uid+'@t.com')
    assert r['user']['user_id']==uid

def t_bc_prescription():
    from app.blockchain_client import LocalBlockchainSim
    import uuid
    s=LocalBlockchainSim()
    pid=str(uuid.uuid4()); did=str(uuid.uuid4())
    s.register_user(pid,'Patient','patient','pk','vk',pid+'@t.com')
    s.register_user(did,'Doctor','doctor','pk','vk',did+'@t.com')
    r=s.create_prescription(pid,did,'hash123','cid-x','kyber-ct')
    rxs=s.get_patient_prescriptions(pid); assert len(rxs)==1
    assert rxs[0]['data_hash']=='hash123'

def t_bc_access():
    from app.blockchain_client import LocalBlockchainSim
    import uuid
    s=LocalBlockchainSim()
    pid=str(uuid.uuid4()); did=str(uuid.uuid4())
    assert not s.has_access(pid,did)
    s.grant_access(pid,did,'rk'); assert s.has_access(pid,did)
    s.revoke_access(pid,did); assert not s.has_access(pid,did)

def t_bc_appointment():
    from app.blockchain_client import LocalBlockchainSim
    import uuid
    s=LocalBlockchainSim()
    pid=str(uuid.uuid4()); did=str(uuid.uuid4())
    s.register_user(pid,'P','patient','pk','vk',pid+'@t.com')
    s.register_user(did,'D','doctor','pk','vk',did+'@t.com')
    r=s.book_appointment(pid,did,int(time.time())+86400)
    s.confirm_appointment(r['appt_id'],'kyber-ct',did)
    a=s.get_doctor_appointments(did); assert a[0]['confirmed'] and a[0]['kyber_exchange_data']=='kyber-ct'

TESTS = [
    ("Kyber: key generation",              t_kyber_keygen),
    ("Kyber: encapsulate + decapsulate",   t_kyber_enc_dec),
    ("Kyber: wrong-key mismatch",          t_kyber_wrong_key),
    ("Kyber: module-level API",            t_kyber_api),
    ("FALCON: key generation",             t_falcon_keygen),
    ("FALCON: sign + verify",              t_falcon_sign_verify),
    ("FALCON: tamper detection",           t_falcon_tamper),
    ("FALCON: wrong-key rejection",        t_falcon_wrong_key),
    ("FALCON: identity tokens",            t_falcon_token),
    ("AES-256-GCM: encrypt + decrypt",     t_aes_enc_dec),
    ("AES-256-GCM: authentication tag",    t_aes_tamper),
    ("AES-256-GCM: AAD binding",           t_aes_aad),
    ("HKDF-SHA256: key derivation",        t_hkdf),
    ("Prescription: full cycle",           t_prescription),
    ("Prescription: Kyber+AES hybrid",     t_hybrid),
    ("Blockchain: user registration",      t_bc_register),
    ("Blockchain: prescription flow",      t_bc_prescription),
    ("Blockchain: access control",         t_bc_access),
    ("Blockchain: appointment flow",       t_bc_appointment),
]

if __name__=='__main__':
    print("""
╔═══════════════════════════════════════════════════╗
║       QuantumEMR — Test Suite (19 tests)          ║
╚═══════════════════════════════════════════════════╝""")
    passed = sum(run(n,f) for n,f in TESTS)
    total  = len(TESTS)
    failed = total - passed
    print(f"\n{'─'*50}")
    print(f"Results: {passed}/{total} passed" + (f", {failed} failed ✗" if failed else " — All tests passed ✓"))
    sys.exit(0 if failed==0 else 1)