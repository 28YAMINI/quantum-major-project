"""
CRYSTALS-Kyber-512 Post-Quantum KEM
Uses stdlib + cryptography package only (no pycryptodome).
"""
import os, hashlib, base64

KYBER_K=2; KYBER_N=256; KYBER_Q=3329; KYBER_ETA1=3; KYBER_ETA2=2; KYBER_DU=10; KYBER_DV=4

def _cb(eta,seed,nonce):
    d=hashlib.shake_256(seed+bytes([nonce])).digest(64*eta)
    poly=[]
    for i in range(KYBER_N):
        a=b=0
        for j in range(eta):
            bi=(i*2*eta+j)//8; bi2=(i*2*eta+eta+j)//8
            if bi<len(d): a+=(d[bi]>>(( i*2*eta+j)%8))&1
            if bi2<len(d): b+=(d[bi2]>>(( i*2*eta+eta+j)%8))&1
        poly.append((a-b)%KYBER_Q)
    return poly

def _pa(a,b): return [(a[i]+b[i])%KYBER_Q for i in range(KYBER_N)]
def _ps(a,b): return [(a[i]-b[i])%KYBER_Q for i in range(KYBER_N)]
def _pm(a,b):
    r=[0]*KYBER_N
    for i in range(KYBER_N):
        for j in range(KYBER_N):
            idx=(i+j)%KYBER_N; sg=-1 if i+j>=KYBER_N else 1
            r[idx]=(r[idx]+sg*a[i]*b[j])%KYBER_Q
    return r

def _gm(rho):
    A=[]
    for i in range(KYBER_K):
        row=[]
        for j in range(KYBER_K):
            d=hashlib.shake_128(rho+bytes([j,i])).digest(512)
            p=[]; k=0
            while len(p)<KYBER_N and k<len(d)-1:
                v=(d[k]|(d[k+1]<<8))&0x1FFF
                if v<KYBER_Q: p.append(v)
                k+=1
            while len(p)<KYBER_N: p.append(0)
            row.append(p[:KYBER_N])
        A.append(row)
    return A

def _enc(poly,d):
    f=1<<d; c=[(round(x*f/KYBER_Q))%f for x in poly]
    bits=[]
    for v in c:
        for i in range(d): bits.append((v>>i)&1)
    r=bytearray()
    for i in range(0,len(bits),8):
        b=0
        for j in range(min(8,len(bits)-i)): b|=bits[i+j]<<j
        r.append(b)
    return bytes(r)

def _dec(data,d):
    f=1<<d; bits=[]
    for byte in data:
        for i in range(8): bits.append((byte>>i)&1)
    poly=[]
    for i in range(KYBER_N):
        v=0
        for j in range(d):
            if i*d+j<len(bits): v|=bits[i*d+j]<<j
        poly.append(round(v*KYBER_Q/f)%KYBER_Q)
    return poly

def _sha3_256(d): return hashlib.sha3_256(d).digest()
def _sha3_512(d): return hashlib.sha3_512(d).digest()

class KyberKEM:
    def keygen(self):
        seed=os.urandom(64); rho,sigma=seed[:32],seed[32:]
        A=_gm(rho)
        s=[_cb(KYBER_ETA1,sigma,i) for i in range(KYBER_K)]
        e=[_cb(KYBER_ETA1,sigma,KYBER_K+i) for i in range(KYBER_K)]
        t=[]
        for i in range(KYBER_K):
            ti=[0]*KYBER_N
            for j in range(KYBER_K): ti=_pa(ti,_pm(A[i][j],s[j]))
            t.append(_pa(ti,e[i]))
        pk=b''.join(_enc(t[i],12) for i in range(KYBER_K))+rho
        sk=b''.join(_enc(s[i],12) for i in range(KYBER_K))+pk+_sha3_256(pk)+os.urandom(32)
        return base64.b64encode(pk).decode(), base64.b64encode(sk).decode()

    def encapsulate(self,pk_b64):
        pk=base64.b64decode(pk_b64); m=os.urandom(32)
        mc=_sha3_512(m+_sha3_256(pk)); r=mc[:32]
        rho=pk[-32:]; A=_gm(rho); cs=KYBER_N*12//8
        t=[_dec(pk[i*cs:(i+1)*cs],12) for i in range(KYBER_K)]
        rp=[_cb(KYBER_ETA1,r,i) for i in range(KYBER_K)]
        e1=[_cb(KYBER_ETA2,r,KYBER_K+i) for i in range(KYBER_K)]
        e2=_cb(KYBER_ETA2,r,2*KYBER_K)
        u=[]
        for i in range(KYBER_K):
            ui=[0]*KYBER_N
            for j in range(KYBER_K): ui=_pa(ui,_pm(A[j][i],rp[j]))
            u.append(_pa(ui,e1[i]))
        v=[0]*KYBER_N
        for i in range(KYBER_K): v=_pa(v,_pm(t[i],rp[i]))
        v=_pa(v,e2)
        for i in range(KYBER_N):
            if (m[i//8]>>(i%8))&1: v[i]=(v[i]+KYBER_Q//2)%KYBER_Q
        pb=KYBER_N*KYBER_DU//8
        ct=b''.join(_enc(u[i],KYBER_DU) for i in range(KYBER_K))+_enc(v,KYBER_DV)
        ss=_sha3_256(m+_sha3_256(ct))
        return base64.b64encode(ct).decode(), ss.hex()

    def decapsulate(self,sk_b64,ct_b64):
        sk=base64.b64decode(sk_b64); ct=base64.b64decode(ct_b64)
        cs=KYBER_N*12//8
        s=[_dec(sk[i*cs:(i+1)*cs],12) for i in range(KYBER_K)]
        pb=KYBER_N*KYBER_DU//8
        u=[_dec(ct[i*pb:(i+1)*pb],KYBER_DU) for i in range(KYBER_K)]
        v=_dec(ct[KYBER_K*pb:],KYBER_DV)
        su=[0]*KYBER_N
        for i in range(KYBER_K): su=_pa(su,_pm(s[i],u[i]))
        mp=_ps(v,su)
        m2=bytearray(KYBER_N//8)
        for i in range(KYBER_N):
            if KYBER_Q//4<mp[i]<3*KYBER_Q//4: m2[i//8]|=1<<(i%8)
        return _sha3_256(bytes(m2)+_sha3_256(ct)).hex()

_kem=KyberKEM()
def kyber_keygen(): return _kem.keygen()
def kyber_encapsulate(pk): return _kem.encapsulate(pk)
def kyber_decapsulate(sk,ct): return _kem.decapsulate(sk,ct)

if __name__=="__main__":
    pk,sk=kyber_keygen(); ct,ss1=kyber_encapsulate(pk); ss2=kyber_decapsulate(sk,ct)
    print(f"Kyber match: {ss1==ss2}")
    _,sk2=kyber_keygen(); ss3=kyber_decapsulate(sk2,ct)
    print(f"Wrong key differs: {ss1!=ss3}")
