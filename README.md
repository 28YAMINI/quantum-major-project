# QuantumEMR — Quantum-Resistant Blockchain EMR System

> Secure Electronic Medical Record sharing using CRYSTALS-Kyber, FALCON, AES-256-GCM, and Ethereum blockchain.

---

## System Overview

| Layer | Technology | Purpose |
|---|---|---|
| Key Exchange | CRYSTALS-Kyber-512 | Post-quantum KEM (replaces RSA/ECDH) |
| Signatures | FALCON-512 | Lattice-based digital signatures |
| Data Encryption | AES-256-GCM | Authenticated symmetric encryption |
| Key Derivation | HKDF-SHA3-256 | Derive AES key from Kyber shared secret |
| Blockchain | Ethereum + Solidity | Immutable audit trail + smart contracts |
| Storage | Local / IPFS | Encrypted prescription blobs (off-chain) |
| Backend | Python + Flask | Web application |
| DB | SQLite | Session/key storage (encrypted) |

---

## Quick Start

### Requirements
- Python 3.9+
- pip

### 1. Clone and install
```bash
cd quantum_emr
pip install -r requirements.txt
```

### 2. Run (auto-seeds demo accounts)
```bash
python run.py
```

Open: **http://localhost:5000**

### 3. Demo Accounts

| Role | Email | Password |
|------|-------|----------|
| Doctor | arjun@quantumemr.com | Doctor@1234 |
| Doctor | priya@quantumemr.com | Doctor@1234 |
| Patient | rahul@quantumemr.com | Patient@1234 |
| Patient | sneha@quantumemr.com | Patient@1234 |
| Admin | admin@quantumemr.com | Admin@1234 |

### 4. Run Tests
```bash
python run.py --test
# or
python tests/test_all.py
```

---

## Project Structure

```
quantum_emr/
├── app.py                        # Flask app factory + entry point
├── run.py                        # One-click setup launcher
├── requirements.txt
├── .env.example
│
├── crypto/
│   ├── kyber_utils.py            # CRYSTALS-Kyber-512 KEM
│   ├── falcon_utils.py           # FALCON-512 signatures
│   └── aes_utils.py              # AES-256-GCM + HKDF
│
├── blockchain/
│   ├── contracts/
│   │   ├── UserRegistry.sol      # User registration smart contract
│   │   └── PrescriptionStore.sol # Prescription + appointment smart contract
│   └── artifacts/                # Compiled ABIs (after deployment)
│
├── app/
│   ├── blockchain_client.py      # Web3 interface + simulation mode
│   ├── models.py                 # SQLite models + key encryption
│   ├── routes/
│   │   ├── auth.py               # Register, Login, Logout
│   │   ├── patient.py            # Patient dashboard, prescriptions, access
│   │   └── doctor.py             # Appointments, key exchange, prescriptions
│   └── templates/
│       ├── base.html             # Dark-themed sidebar layout
│       ├── login.html
│       ├── register.html
│       ├── patient/
│       └── doctor/
│
├── storage/
│   ├── storage_client.py         # Local/IPFS encrypted blob storage
│   └── encrypted_data/           # AES-256-GCM encrypted prescription files
│
├── tests/
│   └── test_all.py               # Full test suite (19 tests)
│
├── scripts/
│   └── deploy_contracts.py       # Ganache smart contract deployment
│
└── data/
    └── quantum_emr.db            # SQLite database (auto-created)
```

---

## Security Architecture

### Encryption Flow (Doctor → Patient)

```
1. REGISTRATION
   Patient → Generate Kyber-512 keypair (pk, sk)
           → Store pk on blockchain
           → Store sk encrypted (AES+scrypt) locally

2. APPOINTMENT CONFIRMATION (Kyber Key Exchange)
   Doctor  → Fetch patient's Kyber public key (pk) from blockchain
           → Encapsulate: (ciphertext, shared_secret) = Kyber.encapsulate(pk)
           → Store ciphertext on blockchain
           → Cache shared_secret temporarily (encrypted)

3. PRESCRIPTION ENCRYPTION
   Doctor  → shared_secret → HKDF-SHA3-256 → AES-256 key
           → Encrypt prescription with AES-256-GCM + HKDF key
           → Sign data_hash with FALCON-512
           → Upload encrypted blob to off-chain storage → get CID
           → Record (data_hash, CID, kyber_ciphertext) on Ethereum

4. PATIENT DECRYPTION
   Patient → Fetch kyber_ciphertext from blockchain
           → shared_secret = Kyber.decapsulate(sk, ciphertext)
           → AES key = HKDF-SHA3-256(shared_secret)
           → Decrypt blob from storage with AES-256-GCM
           → Verify FALCON signature
```

### Patient-Controlled Access (Proxy Re-Encryption)

```
Patient grants access to Doctor B:
  rk = derive_reencryption_key(patient_sk, doctorB_pk)
  Store rk_hash on blockchain
  Doctor B can now be given the re-encryption key out-of-band
  to access patient's historical records
```

---

## Live Blockchain (Ganache Setup)

### Install Ganache
```bash
npm install -g ganache
ganache --port 7545
```

### Deploy Contracts
```bash
pip install py-solc-x web3
python scripts/deploy_contracts.py
```

### Enable Live Mode
In `.env`:
```
BLOCKCHAIN_MODE=live
GANACHE_URL=http://127.0.0.1:7545
CONTRACT_USER_REGISTRY=0x...
CONTRACT_PRESCRIPTION_STORE=0x...
```

---

## Production Upgrades

### Replace simulated crypto with real liboqs:
```bash
pip install pyoqs
```
Then in `crypto/kyber_utils.py`:
```python
from oqs import KeyEncapsulation
kem = KeyEncapsulation('Kyber512')
pk = kem.generate_keypair()
ct, ss = kem.encap_secret(pk)
ss_dec = kem.decap_secret(ct)
```

### Replace local storage with IPFS:
```bash
pip install ipfshttpclient
```
Set `STORAGE_BACKEND=ipfs` in `.env`.

### Deploy to Ethereum Sepolia testnet:
```
GANACHE_URL=https://sepolia.infura.io/v3/YOUR_KEY
```

---

## Test Results

```
✓ Kyber: key generation
✓ Kyber: encapsulate + decapsulate
✓ Kyber: wrong key mismatch
✓ Kyber: module-level API
✓ FALCON: key generation
✓ FALCON: sign + verify
✓ FALCON: tamper detection
✓ FALCON: wrong key rejection
✓ FALCON: identity tokens
✓ AES-256-GCM: encrypt + decrypt
✓ AES-256-GCM: authentication tag
✓ AES-256-GCM: AAD binding
✓ HKDF-SHA3: key derivation
✓ Prescription: full encrypt/decrypt
✓ Prescription: Kyber+AES hybrid
✓ Blockchain: user registration
✓ Blockchain: prescription flow
✓ Blockchain: access control
✓ Blockchain: appointment flow

Results: 19/19 passed ✓
```
