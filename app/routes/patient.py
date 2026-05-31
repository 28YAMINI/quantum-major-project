import time, json
from flask import (Blueprint, request, session, redirect,
                   url_for, flash, render_template, send_file)
from functools import wraps
from io import BytesIO

from app.models import UserModel, KeyExchangeCache, NotificationModel
from app.blockchain_client import get_blockchain_client
from storage.storage_client import retrieve_encrypted_prescription
from crypto import (kyber_encapsulate, kyber_decapsulate,
                    decrypt_prescription, compute_hash,
                    derive_reencryption_key)

patient_bp = Blueprint('patient', __name__, url_prefix='/patient')


def get_current_patient():
    """
    Always re-validate the session against the database.
    Returns the DB user dict or None.
    Ignores any stale cookie data.
    """
    uid = session.get('user_id', '')
    if not uid:
        return None
    user = UserModel.get_by_id(uid)
    if not user or user['role'] != 'patient' or not user['active']:
        return None
    # Refresh session to keep it consistent
    session['name']  = user['name']
    session['role']  = user['role']
    session['email'] = user['email']
    return user


def patient_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        user = get_current_patient()
        if not user:
            session.clear()
            flash('Please log in as a patient.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


@patient_bp.route('/dashboard')
@patient_required
def dashboard():
    user  = get_current_patient()
    bc    = get_blockchain_client()
    pid   = user['user_id']
    rxs   = bc.get_patient_prescriptions(pid)
    appts = bc.get_patient_appointments(pid)
    notifs = NotificationModel.get_unread(pid)
    for a in appts:
        doc = UserModel.get_by_id(a['doctor_id']) or bc.get_user(a['doctor_id'])
        a['doctor_name'] = doc['name'] if doc else 'Unknown'
    for rx in rxs:
        doc = UserModel.get_by_id(rx['doctor_id']) or bc.get_user(rx['doctor_id'])
        rx['doctor_name'] = doc['name'] if doc else 'Unknown'
    return render_template('patient/dashboard.html',
                           prescriptions=rxs, appointments=appts,
                           notifications=notifs,
                           rx_count=len(rxs), appt_count=len(appts))


@patient_bp.route('/doctors')
@patient_required
def doctor_list():
    user    = get_current_patient()
    bc      = get_blockchain_client()
    doctors = bc.get_all_doctors()
    for d in doctors:
        d['access_granted'] = bc.has_access(user['user_id'], d['user_id'])
    return render_template('patient/doctors.html', doctors=doctors)


@patient_bp.route('/book-appointment/<doctor_id>', methods=['POST'])
@patient_required
def book_appointment(doctor_id):
    user = get_current_patient()
    bc   = get_blockchain_client()
    pid  = user['user_id']
    scheduled_ts = int(time.time()) + 86400
    s = request.form.get('scheduled_at', '')
    if s:
        try:
            from datetime import datetime
            scheduled_ts = int(datetime.fromisoformat(s).timestamp())
        except Exception:
            pass
    result  = bc.book_appointment(pid, doctor_id, scheduled_ts)
    appt_id = result['appt_id']
    doctor  = bc.get_user(doctor_id) or UserModel.get_by_id(doctor_id)
    if doctor:
        NotificationModel.create(doctor_id,
            f"New appointment from {user['name']} (ID: {appt_id[:8]})")
    flash(f'Appointment booked! ID: {appt_id[:8]}', 'success')
    return redirect(url_for('patient.dashboard'))


@patient_bp.route('/grant-access/<doctor_id>', methods=['POST'])
@patient_required
def grant_access(doctor_id):
    user   = get_current_patient()
    bc     = get_blockchain_client()
    pid    = user['user_id']
    doctor = bc.get_user(doctor_id) or UserModel.get_by_id(doctor_id)
    if not doctor:
        flash('Doctor not found.', 'error')
        return redirect(url_for('patient.doctor_list'))
    try:
        kyber_sk, _ = UserModel.get_private_keys(pid)
        rk      = derive_reencryption_key(kyber_sk[:64], doctor['kyber_public_key'][:64])
        rk_hash = compute_hash(rk.encode())
    except Exception:
        rk_hash = compute_hash(f"{pid}:{doctor_id}".encode())
    bc.grant_access(pid, doctor_id, rk_hash)
    flash(f'Access granted to Dr. {doctor["name"]}', 'success')
    return redirect(url_for('patient.doctor_list'))


@patient_bp.route('/revoke-access/<doctor_id>', methods=['POST'])
@patient_required
def revoke_access(doctor_id):
    user = get_current_patient()
    bc   = get_blockchain_client()
    bc.revoke_access(user['user_id'], doctor_id)
    flash('Access revoked.', 'info')
    return redirect(url_for('patient.doctor_list'))


@patient_bp.route('/prescriptions')
@patient_required
def prescriptions():
    user = get_current_patient()
    bc   = get_blockchain_client()
    rxs  = bc.get_patient_prescriptions(user['user_id'])
    for rx in rxs:
        doc = UserModel.get_by_id(rx['doctor_id']) or bc.get_user(rx['doctor_id'])
        rx['doctor_name'] = doc['name'] if doc else 'Unknown'
    return render_template('patient/prescriptions.html', prescriptions=rxs)


@patient_bp.route('/prescription/<rx_id>/view')
@patient_required
def view_prescription(rx_id):
    # Always get user fresh from DB — never trust stale session
    user = get_current_patient()
    bc   = get_blockchain_client()
    pid  = user['user_id']

    rx = bc.get_prescription(rx_id)
    if not rx or rx['patient_id'] != pid:
        flash('Prescription not found or access denied.', 'error')
        return redirect(url_for('patient.prescriptions'))

    try:
        kyber_sk, _ = UserModel.get_private_keys(pid)
    except Exception as e:
        flash(f'Step1 failed: {e}', 'error')
        return redirect(url_for('patient.prescriptions'))

    try:
        shared_secret = kyber_decapsulate(kyber_sk, rx['kyber_ciphertext'])
    except Exception as e:
        flash(f'Step2 failed: {e}', 'error')
        return redirect(url_for('patient.prescriptions'))

    try:
        blob = retrieve_encrypted_prescription(rx['ciphertext_cid'])
    except Exception as e:
        flash(f'Step3 failed: {e}', 'error')
        return redirect(url_for('patient.prescriptions'))

    try:
        rx_data = decrypt_prescription(blob, shared_secret, pid)
    except Exception as e:
        flash(f'Step4 failed: {e}', 'error')
        return redirect(url_for('patient.prescriptions'))

    doc = UserModel.get_by_id(rx['doctor_id']) or bc.get_user(rx['doctor_id'])
    return render_template('patient/view_prescription.html',
                           rx=rx, rx_data=rx_data,
                           doctor_name=doc['name'] if doc else 'Unknown')


@patient_bp.route('/prescription/<rx_id>/download')
@patient_required
def download_prescription(rx_id):
    user = get_current_patient()
    bc   = get_blockchain_client()
    pid  = user['user_id']

    rx = bc.get_prescription(rx_id)
    if not rx or rx['patient_id'] != pid:
        flash('Access denied.', 'error')
        return redirect(url_for('patient.prescriptions'))

    try:
        kyber_sk, _    = UserModel.get_private_keys(pid)
        shared_secret  = kyber_decapsulate(kyber_sk, rx['kyber_ciphertext'])
        blob           = retrieve_encrypted_prescription(rx['ciphertext_cid'])
        rx_data        = decrypt_prescription(blob, shared_secret, pid)
    except Exception as e:
        flash(f'Download failed: {e}', 'error')
        return redirect(url_for('patient.prescriptions'))

    content = _build_text(rx_data, rx)
    buf = BytesIO(content.encode('utf-8'))
    buf.seek(0)
    return send_file(buf, as_attachment=True,
                     download_name=f"prescription_{rx_id[:8]}.txt",
                     mimetype='text/plain')


def _build_text(rx_data, rx_meta):
    from datetime import datetime
    created = datetime.fromtimestamp(
        rx_meta.get('created_at', 0)).strftime('%Y-%m-%d %H:%M')
    meds = ''
    for m in rx_data.get('medications', []):
        meds += f"  * {m.get('name','')} {m.get('dose','')}\n"
        meds += f"    {m.get('frequency','')} for {m.get('duration','')}\n"
    return f"""QUANTUM-SECURED MEDICAL PRESCRIPTION
Date     : {created}
RX ID    : {rx_meta.get('rx_id','')[:16]}
Block    : #{rx_meta.get('block','N/A')}

Patient  : {rx_data.get('patient_name','N/A')}
Doctor   : {rx_data.get('doctor_name','N/A')}

DIAGNOSIS: {rx_data.get('diagnosis','N/A')}

MEDICATIONS:
{meds}
NOTES    : {rx_data.get('notes','None')}
FOLLOW-UP: {rx_data.get('followup','As needed')}
"""
