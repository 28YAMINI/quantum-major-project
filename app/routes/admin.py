"""Admin Routes - User management, Audit log, System stats."""

from flask import Blueprint, request, session, redirect, url_for, flash, render_template
from functools import wraps
from app.models import UserModel
from app.blockchain_client import get_blockchain_client

admin_bp = Blueprint('admin', __name__, url_prefix='/admin')


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session or session.get('role') != 'admin':
            flash('Admin access required.', 'error')
            return redirect(url_for('auth.login'))
        return f(*args, **kwargs)
    return decorated


@admin_bp.route('/dashboard')
@admin_required
def dashboard():
    bc = get_blockchain_client()
    all_users = UserModel.get_all_by_role('patient') + UserModel.get_all_by_role('doctor')
    audit = bc.get_audit_log(100)
    return render_template('admin/dashboard.html',
                           users=all_users, audit=audit,
                           patient_count=len(UserModel.get_all_by_role('patient')),
                           doctor_count=len(UserModel.get_all_by_role('doctor')))


@admin_bp.route('/audit')
@admin_required
def audit_log():
    bc = get_blockchain_client()
    audit = bc.get_audit_log(200)
    return render_template('admin/audit.html', audit=audit)
