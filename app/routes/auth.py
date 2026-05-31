from flask import (Blueprint, request, session, redirect,
                   url_for, flash, render_template, jsonify)
from app.models import UserModel
from app.blockchain_client import get_blockchain_client
from crypto import kyber_keygen, falcon_keygen

auth_bp = Blueprint('auth', __name__)


@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'GET':
        return render_template('register.html')
    name     = request.form.get('name', '').strip()
    email    = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')
    role     = request.form.get('role', '')
    if not all([name, email, password, role]):
        flash('All fields are required.', 'error')
        return render_template('register.html')
    if role not in ('patient', 'doctor'):
        flash('Invalid role.', 'error')
        return render_template('register.html')
    if len(password) < 8:
        flash('Password must be at least 8 characters.', 'error')
        return render_template('register.html')
    if UserModel.get_by_email(email):
        flash('Email already registered.', 'error')
        return render_template('register.html')
    kyber_pk, kyber_sk = kyber_keygen()
    falcon_vk, falcon_sk = falcon_keygen()
    user = UserModel.create(name=name, email=email, password=password,
                            role=role, kyber_pk=kyber_pk, kyber_sk=kyber_sk,
                            falcon_vk=falcon_vk, falcon_sk=falcon_sk)
    bc = get_blockchain_client()
    try:
        bc.register_user(user_id=user['user_id'], name=name, role=role,
                         kyber_pk=kyber_pk, falcon_vk=falcon_vk,
                         email=email, wallet=user['wallet_address'])
    except Exception as e:
        flash(f'Blockchain registration failed: {e}', 'error')
        return render_template('register.html')
    flash('Registration successful! Please log in.', 'success')
    return redirect(url_for('auth.login'))


@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template('login.html')
    email    = request.form.get('email', '').strip().lower()
    password = request.form.get('password', '')
    user = UserModel.authenticate(email, password)
    if not user:
        flash('Invalid email or password.', 'error')
        return render_template('login.html')

    # Completely clear old session before setting new one
    session.clear()
    session.permanent = True
    session['user_id'] = user['user_id']
    session['name']    = user['name']
    session['role']    = user['role']
    session['email']   = user['email']

    role = user['role']
    if role == 'patient': return redirect(url_for('patient.dashboard'))
    if role == 'doctor':  return redirect(url_for('doctor.dashboard'))
    if role == 'admin':   return redirect(url_for('admin.dashboard'))
    return redirect(url_for('auth.login'))


@auth_bp.route('/logout')
def logout():
    session.clear()
    flash('You have been logged out.', 'info')
    return redirect(url_for('auth.login'))


@auth_bp.route('/api/check-email')
def check_email():
    email  = request.args.get('email', '').lower()
    exists = UserModel.get_by_email(email) is not None
    return jsonify({'exists': exists})
