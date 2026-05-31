"""
Doctor Routes — private keys loaded directly from server (no password needed).
"""
import time, json
from flask import (Blueprint, request, session, redirect,
                   url_for, flash, render_template)
from functools import wraps

from app.models import UserModel, KeyExchangeCache, NotificationModel
from app.blockchain_client import get_blockchain_client
from storage.storage_client import store_encrypted_prescription
from crypto import (kyber_encapsulate, falcon_sign,
                    encrypt_prescription, compute_hash)

doctor_bp = Blueprint('doctor', __name__, url_prefix='/doctor')


def doctor_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'doctor':
            flash('Please log in as a doctor.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


@doctor_bp.route('/dashboard')
@doctor_required
def dashboard():
    bc        = get_blockchain_client()
    doctor_id = session['user_id']
    appts  = bc.get_doctor_appointments(doctor_id)
    notifs = NotificationModel.get_unread(doctor_id)
    for a in appts:
        p = UserModel.get_by_id(a['patient_id']) or bc.get_user(a['patient_id'])
        a['patient_name'] = p['name'] if p else 'Unknown'
    pending   = [a for a in appts if not a['confirmed']]
    confirmed = [a for a in appts if a['confirmed'] and not a['completed']]
    completed = [a for a in appts if a['completed']]
    return render_template('doctor/dashboard.html',
                           pending=pending, confirmed=confirmed,
                           completed=completed, notifications=notifs,
                           total=len(appts))


@doctor_bp.route('/appointments')
@doctor_required
def appointments():
    bc        = get_blockchain_client()
    doctor_id = session['user_id']
    appts     = bc.get_doctor_appointments(doctor_id)
    for a in appts:
        p = UserModel.get_by_id(a['patient_id']) or bc.get_user(a['patient_id'])
        a['patient_name'] = p['name'] if p else 'Unknown'
    return render_template('doctor/appointments.html', appointments=appts)


@doctor_bp.route('/confirm-appointment/<appt_id>', methods=['POST'])
@doctor_required
def confirm_appointment(appt_id):
    bc        = get_blockchain_client()
    doctor_id = session['user_id']

    appts = bc.get_doctor_appointments(doctor_id)
    appt  = next((a for a in appts if a['appt_id'] == appt_id), None)
    if not appt:
        flash('Appointment not found.', 'error')
        return redirect(url_for('doctor.appointments'))

    patient_id = appt['patient_id']
    patient    = UserModel.get_by_id(patient_id) or bc.get_user(patient_id)
    if not patient:
        flash('Patient not found.', 'error')
        return redirect(url_for('doctor.appointments'))

    # Kyber key exchange
    patient_kyber_pk        = patient.get('kyber_public_key', '')
    kyber_ct, shared_secret = kyber_encapsulate(patient_kyber_pk)

    # Cache shared secret (server-side, no password)
    KeyExchangeCache.store(
        patient_id=patient_id, doctor_id=doctor_id,
        kyber_ct=kyber_ct, shared_secret=shared_secret
    )
    bc.confirm_appointment(appt_id, kyber_ct, doctor_id)
    NotificationModel.create(patient_id,
        f"Dr. {session['name']} confirmed your appointment. "
        f"Quantum key exchange completed.")

    flash('Appointment confirmed. Kyber key exchange successful!', 'success')
    return redirect(url_for('doctor.appointments'))


@doctor_bp.route('/write-prescription/<appt_id>', methods=['GET', 'POST'])
@doctor_required
def write_prescription(appt_id):
    bc        = get_blockchain_client()
    doctor_id = session['user_id']

    appts = bc.get_doctor_appointments(doctor_id)
    appt  = next((a for a in appts if a['appt_id'] == appt_id), None)
    if not appt or not appt.get('confirmed'):
        flash('Appointment not confirmed or not found.', 'error')
        return redirect(url_for('doctor.appointments'))

    patient_id = appt['patient_id']
    patient    = UserModel.get_by_id(patient_id) or bc.get_user(patient_id)

    if request.method == 'GET':
        return render_template('doctor/write_prescription.html',
                               appt=appt, patient=patient)

    # ── POST: create prescription ──────────────────────────────────────────
    diagnosis  = request.form.get('diagnosis', '').strip()
    notes      = request.form.get('notes', '').strip()
    followup   = request.form.get('followup', 'As needed').strip()
    speciality = request.form.get('speciality', 'General Physician').strip()

    med_names = request.form.getlist('med_name[]')
    med_doses = request.form.getlist('med_dose[]')
    med_freqs = request.form.getlist('med_freq[]')
    med_durs  = request.form.getlist('med_dur[]')

    medications = []
    for i, name in enumerate(med_names):
        if name.strip():
            medications.append({
                'name':      name.strip(),
                'dose':      med_doses[i].strip() if i < len(med_doses) else '',
                'frequency': med_freqs[i].strip() if i < len(med_freqs) else '',
                'duration':  med_durs[i].strip()  if i < len(med_durs)  else ''
            })

    if not diagnosis or not medications:
        flash('Diagnosis and at least one medication are required.', 'error')
        return render_template('doctor/write_prescription.html',
                               appt=appt, patient=patient)

    rx_data = {
        'patient_id':        patient_id,
        'patient_name':      patient.get('name', 'Patient'),
        'doctor_id':         doctor_id,
        'doctor_name':       session['name'],
        'doctor_speciality': speciality,
        'diagnosis':         diagnosis,
        'medications':       medications,
        'notes':             notes,
        'followup':          followup,
        'issued_at':         int(time.time()),
        'appointment_id':    appt_id
    }

    # Retrieve shared secret from cache (server-side, no password)
    kx = KeyExchangeCache.get_by_pair(patient_id, doctor_id)
    if not kx:
        flash('Key exchange session expired. Please confirm the appointment again.',
              'error')
        return redirect(url_for('doctor.appointments'))

    shared_secret = kx['shared_secret']
    kyber_ct      = kx['kyber_ciphertext']

    # Encrypt with AES-256-GCM
    encrypted_blob = encrypt_prescription(rx_data, shared_secret, patient_id)
    data_hash      = compute_hash(
        json.dumps(rx_data, sort_keys=True).encode())

    # FALCON signature (best-effort)
    try:
        _, falcon_sk = UserModel.get_private_keys(doctor_id)
        falcon_sign(falcon_sk, data_hash.encode())
    except Exception:
        pass

    # Store off-chain
    cid = store_encrypted_prescription(encrypted_blob)

    # Record on blockchain
    result = bc.create_prescription(
        patient_id=patient_id, doctor_id=doctor_id,
        data_hash=data_hash, ciphertext_cid=cid,
        kyber_ciphertext=kyber_ct
    )

    NotificationModel.create(patient_id,
        f"Dr. {session['name']} has issued a new prescription. Log in to view it.")

    flash(f'Prescription created successfully! RX-ID: {result["rx_id"][:8]}',
          'success')
    return redirect(url_for('doctor.appointments'))


@doctor_bp.route('/patients')
@doctor_required
def patients():
    bc        = get_blockchain_client()
    doctor_id = session['user_id']
    all_p     = bc.get_all_patients()
    for p in all_p:
        p['has_access'] = bc.has_access(p['user_id'], doctor_id)
    return render_template('doctor/patients.html', patients=all_p)
