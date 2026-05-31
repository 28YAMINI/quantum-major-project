import os, sys
from pathlib import Path
from datetime import timedelta
from flask import Flask, render_template, session, redirect, url_for

PROJECT_ROOT = Path(__file__).parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.models import init_db
from app.routes.auth import auth_bp
from app.routes.patient import patient_bp
from app.routes.doctor import doctor_bp
from app.routes.admin import admin_bp


def create_app():
    flask_app = Flask(__name__,
        template_folder='app/templates',
        static_folder='app/static')

    # Read secret from file so it stays the same across restarts
    # but changes when reset.py is run
    secret_file = PROJECT_ROOT / 'data' / 'flask_secret.txt'
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    if secret_file.exists():
        secret = secret_file.read_text().strip()
    else:
        import secrets
        secret = secrets.token_hex(32)
        secret_file.write_text(secret)

    flask_app.config.update(
        SECRET_KEY=secret,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        MAX_CONTENT_LENGTH=16 * 1024 * 1024)

    with flask_app.app_context():
        init_db()
        _sync_seed_data()

    flask_app.register_blueprint(auth_bp)
    flask_app.register_blueprint(patient_bp)
    flask_app.register_blueprint(doctor_bp)
    flask_app.register_blueprint(admin_bp)

    @flask_app.route('/')
    def index():
        if 'user_id' not in session:
            return redirect(url_for('auth.login'))
        role = session.get('role', '')
        if role == 'patient': return redirect(url_for('patient.dashboard'))
        if role == 'doctor':  return redirect(url_for('doctor.dashboard'))
        if role == 'admin':   return redirect(url_for('admin.dashboard'))
        return redirect(url_for('auth.login'))

    @flask_app.route('/security-info')
    def security_info():
        return render_template('security_info.html')

    @flask_app.errorhandler(404)
    def not_found(e): return "<h2>404</h2>", 404

    @flask_app.errorhandler(500)
    def server_error(e): return f"<h2>500</h2><pre>{e}</pre>", 500

    return flask_app


def _sync_seed_data():
    from app.models import UserModel
    from app.blockchain_client import get_blockchain_client
    from crypto import kyber_keygen, falcon_keygen
    bc = get_blockchain_client()
    for name, email, pw, role in [
        ('Admin User',       'admin@quantumemr.com', 'Admin@1234',   'admin'),
        ('Dr. Arjun Sharma', 'arjun@quantumemr.com', 'Doctor@1234',  'doctor'),
        ('Dr. Priya Reddy',  'priya@quantumemr.com', 'Doctor@1234',  'doctor'),
        ('Rahul Kumar',      'rahul@quantumemr.com', 'Patient@1234', 'patient'),
        ('Sneha Patel',      'sneha@quantumemr.com', 'Patient@1234', 'patient'),
    ]:
        db_user = UserModel.get_by_email(email)
        if not db_user:
            kpk, ksk = kyber_keygen()
            fvk, fsk = falcon_keygen()
            db_user = UserModel.create(name, email, pw, role, kpk, ksk, fvk, fsk)
            print(f"  [Seed] {email}")
        uid = db_user['user_id']
        if role in ('patient', 'doctor') and not bc.get_user(uid):
            try:
                bc.register_user(user_id=uid, name=name, role=role,
                                 kyber_pk=db_user.get('kyber_public_key',''),
                                 falcon_vk=db_user.get('falcon_verify_key',''),
                                 email=email, wallet=db_user.get('wallet_address',''))
            except Exception:
                pass


BANNER = """
╔══════════════════════════════════════════════════════════╗
║       QuantumEMR — Quantum-Safe Health Records           ║
╠══════════════════════════════════════════════════════════╣
║  URL  →  http://localhost:5000                           ║
║  DOCTOR  : arjun@quantumemr.com  / Doctor@1234          ║
║  PATIENT : rahul@quantumemr.com  / Patient@1234         ║
╚══════════════════════════════════════════════════════════╝
"""

if __name__ == '__main__':
    print(BANNER)
    flask_app = create_app()
    flask_app.run(debug=True, host='0.0.0.0', port=5000)
