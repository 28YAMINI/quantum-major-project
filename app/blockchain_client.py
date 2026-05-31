"""
Blockchain Client — persistent JSON-backed simulation.
Data survives server restarts. Switch to Web3/Ganache by setting BLOCKCHAIN_MODE=live.
"""
import os, json, time, hashlib, uuid
from pathlib import Path
from typing import Optional

DATA_DIR = Path(__file__).parent.parent / "data"
DATA_DIR.mkdir(parents=True, exist_ok=True)
BC_FILE = DATA_DIR / "blockchain_state.json"


class LocalBlockchainSim:
    """Persistent in-memory blockchain simulation backed by a JSON file."""

    def __init__(self):
        self._load()

    def _load(self):
        if BC_FILE.exists():
            try:
                with open(BC_FILE) as f:
                    state = json.load(f)
                self.users         = state.get('users', {})
                self.prescriptions = state.get('prescriptions', {})
                self.appointments  = state.get('appointments', {})
                self.patient_rxs   = state.get('patient_rxs', {})
                self.doctor_appts  = state.get('doctor_appts', {})
                self.patient_appts = state.get('patient_appts', {})
                self.access_grants = state.get('access_grants', {})
                self.re_enc_keys   = state.get('re_enc_keys', {})
                self.audit_log     = state.get('audit_log', [])
                self.block_number  = state.get('block_number', 1000)
                self.tx_count      = state.get('tx_count', 0)
                return
            except Exception:
                pass
        # Fresh state
        self.users={};self.prescriptions={};self.appointments={}
        self.patient_rxs={};self.doctor_appts={};self.patient_appts={}
        self.access_grants={};self.re_enc_keys={};self.audit_log=[]
        self.block_number=1000;self.tx_count=0

    def _save(self):
        state = {
            'users':self.users,'prescriptions':self.prescriptions,
            'appointments':self.appointments,'patient_rxs':self.patient_rxs,
            'doctor_appts':self.doctor_appts,'patient_appts':self.patient_appts,
            'access_grants':self.access_grants,'re_enc_keys':self.re_enc_keys,
            'audit_log':self.audit_log[-500:],  # keep last 500 entries
            'block_number':self.block_number,'tx_count':self.tx_count
        }
        with open(BC_FILE, 'w') as f:
            json.dump(state, f, indent=2)

    def _next_tx(self):
        self.tx_count += 1
        self.block_number += 1
        tx = "0x" + hashlib.sha3_256(f"tx{self.tx_count}{time.time()}".encode()).hexdigest()
        self._save()
        return tx

    def _log(self, resource_id, actor, action):
        self.audit_log.append({
            'resource_id': resource_id, 'actor': actor,
            'action': action, 'timestamp': int(time.time()),
            'block': self.block_number
        })

    # ── User Registry ──────────────────────────────────────────────────────

    def register_user(self, user_id, name, role, kyber_pk, falcon_vk,
                      email, wallet=None):
        if user_id in self.users:
            raise ValueError("User already registered")
        if not wallet:
            wallet = "0x" + hashlib.sha3_256(user_id.encode()).hexdigest()[:40]
        user = {
            'user_id': user_id, 'wallet': wallet, 'name': name,
            'role': role, 'email': email,
            'kyber_public_key': kyber_pk, 'falcon_verify_key': falcon_vk,
            'registered_at': int(time.time()), 'active': True,
            'block': self.block_number
        }
        self.users[user_id] = user
        self._log(user_id, wallet, "REGISTER_USER")
        self._next_tx()
        return {'tx_hash': self._next_tx(), 'user': user}

    def get_user(self, user_id):
        return self.users.get(user_id)

    def get_all_doctors(self):
        return [u for u in self.users.values() if u['role']=='doctor' and u['active']]

    def get_all_patients(self):
        return [u for u in self.users.values() if u['role']=='patient' and u['active']]

    # ── Access Control ─────────────────────────────────────────────────────

    def grant_access(self, patient_id, doctor_id, rk_hash):
        key = f"{patient_id}:{doctor_id}"
        self.access_grants[key] = True
        self.re_enc_keys[key] = rk_hash
        self._log(patient_id, patient_id, f"GRANT_ACCESS:{doctor_id}")
        return {'tx_hash': self._next_tx()}

    def revoke_access(self, patient_id, doctor_id):
        key = f"{patient_id}:{doctor_id}"
        self.access_grants[key] = False
        self.re_enc_keys.pop(key, None)
        self._log(patient_id, patient_id, f"REVOKE_ACCESS:{doctor_id}")
        return {'tx_hash': self._next_tx()}

    def has_access(self, patient_id, doctor_id):
        return self.access_grants.get(f"{patient_id}:{doctor_id}", False)

    def get_re_encryption_key(self, patient_id, doctor_id):
        return self.re_enc_keys.get(f"{patient_id}:{doctor_id}")

    # ── Prescriptions ──────────────────────────────────────────────────────

    def create_prescription(self, patient_id, doctor_id, data_hash,
                            ciphertext_cid, kyber_ciphertext):
        rx_id = str(uuid.uuid4())
        rx = {
            'rx_id': rx_id, 'patient_id': patient_id, 'doctor_id': doctor_id,
            'data_hash': data_hash, 'ciphertext_cid': ciphertext_cid,
            'kyber_ciphertext': kyber_ciphertext,
            'created_at': int(time.time()), 'revoked': False,
            'block': self.block_number
        }
        self.prescriptions[rx_id] = rx
        self.patient_rxs.setdefault(patient_id, []).append(rx_id)
        self._log(rx_id, doctor_id, "CREATE_PRESCRIPTION")
        return {'tx_hash': self._next_tx(), 'rx_id': rx_id}

    def get_prescription(self, rx_id):
        return self.prescriptions.get(rx_id)

    def get_patient_prescriptions(self, patient_id):
        return [self.prescriptions[r] for r in self.patient_rxs.get(patient_id, [])
                if r in self.prescriptions]

    def revoke_prescription(self, rx_id, actor_id):
        if rx_id not in self.prescriptions:
            raise ValueError("Not found")
        self.prescriptions[rx_id]['revoked'] = True
        self._log(rx_id, actor_id, "REVOKE_PRESCRIPTION")
        return {'tx_hash': self._next_tx()}

    # ── Appointments ───────────────────────────────────────────────────────

    def book_appointment(self, patient_id, doctor_id, scheduled_at):
        appt_id = str(uuid.uuid4())
        appt = {
            'appt_id': appt_id, 'patient_id': patient_id,
            'doctor_id': doctor_id, 'scheduled_at': scheduled_at,
            'created_at': int(time.time()), 'confirmed': False,
            'completed': False, 'kyber_exchange_data': None,
            'block': self.block_number
        }
        self.appointments[appt_id] = appt
        self.doctor_appts.setdefault(doctor_id, []).append(appt_id)
        self.patient_appts.setdefault(patient_id, []).append(appt_id)
        self._log(appt_id, patient_id, "BOOK_APPOINTMENT")
        return {'tx_hash': self._next_tx(), 'appt_id': appt_id}

    def confirm_appointment(self, appt_id, kyber_data, doctor_id):
        appt = self.appointments.get(appt_id)
        if not appt: raise ValueError("Not found")
        if appt['doctor_id'] != doctor_id: raise ValueError("Not authorized")
        appt['confirmed'] = True
        appt['kyber_exchange_data'] = kyber_data
        self._log(appt_id, doctor_id, "CONFIRM_APPOINTMENT")
        return {'tx_hash': self._next_tx()}

    def get_doctor_appointments(self, doctor_id):
        return [self.appointments[a] for a in self.doctor_appts.get(doctor_id, [])
                if a in self.appointments]

    def get_patient_appointments(self, patient_id):
        return [self.appointments[a] for a in self.patient_appts.get(patient_id, [])
                if a in self.appointments]

    def get_audit_log(self, limit=50):
        return self.audit_log[-limit:]


# ── Web3 live mode (optional) ──────────────────────────────────────────────

try:
    from web3 import Web3
    WEB3_AVAILABLE = True
except ImportError:
    WEB3_AVAILABLE = False


class BlockchainClient:
    def __init__(self, mode='sim', ganache_url='http://127.0.0.1:7545'):
        self._sim = LocalBlockchainSim()
        self.mode = 'sim'
        if mode == 'live' and WEB3_AVAILABLE:
            self.w3 = Web3(Web3.HTTPProvider(ganache_url))
            if self.w3.is_connected():
                print(f"[Blockchain] Connected to {ganache_url}")
                self.mode = 'live'
            else:
                print("[Blockchain] Ganache not reachable, using persistent simulation")
        else:
            print(f"[Blockchain] Using persistent simulation → {BC_FILE}")

    # All methods delegate to simulation (add Web3 overrides here for live mode)
    def register_user(self, **kw):           return self._sim.register_user(**kw)
    def get_user(self, uid):                 return self._sim.get_user(uid)
    def get_all_doctors(self):               return self._sim.get_all_doctors()
    def get_all_patients(self):              return self._sim.get_all_patients()
    def grant_access(self, p, d, rk):        return self._sim.grant_access(p, d, rk)
    def revoke_access(self, p, d):           return self._sim.revoke_access(p, d)
    def has_access(self, p, d):              return self._sim.has_access(p, d)
    def get_re_encryption_key(self, p, d):   return self._sim.get_re_encryption_key(p, d)
    def create_prescription(self, **kw):     return self._sim.create_prescription(**kw)
    def get_prescription(self, rx_id):       return self._sim.get_prescription(rx_id)
    def get_patient_prescriptions(self, pid):return self._sim.get_patient_prescriptions(pid)
    def book_appointment(self, p, d, t):     return self._sim.book_appointment(p, d, t)
    def confirm_appointment(self, a, k, d):  return self._sim.confirm_appointment(a, k, d)
    def get_doctor_appointments(self, did):  return self._sim.get_doctor_appointments(did)
    def get_patient_appointments(self, pid): return self._sim.get_patient_appointments(pid)
    def get_audit_log(self, limit=50):       return self._sim.get_audit_log(limit)


_client = None

def get_blockchain_client() -> BlockchainClient:
    global _client
    if _client is None:
        mode = os.environ.get('BLOCKCHAIN_MODE', 'sim')
        url  = os.environ.get('GANACHE_URL', 'http://127.0.0.1:7545')
        _client = BlockchainClient(mode=mode, ganache_url=url)
    return _client
