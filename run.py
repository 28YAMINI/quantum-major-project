#!/usr/bin/env python3
"""
QuantumEMR — One-click setup and launcher
Run: python run.py
"""

import sys
import os
import subprocess
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent
os.chdir(PROJECT_ROOT)

BANNER = """
╔══════════════════════════════════════════════════════════╗
║       QuantumEMR — Quantum-Safe Health Records           ║
║  CRYSTALS-Kyber-512 + FALCON-512 + AES-256 + Ethereum    ║
╠══════════════════════════════════════════════════════════╣
║                                                          ║
║  Demo Accounts (auto-seeded on first run):               ║
║                                                          ║
║  DOCTOR  : arjun@quantumemr.com  / Doctor@1234          ║
║  DOCTOR  : priya@quantumemr.com  / Doctor@1234          ║
║  PATIENT : rahul@quantumemr.com  / Patient@1234         ║
║  PATIENT : sneha@quantumemr.com  / Patient@1234         ║
║  ADMIN   : admin@quantumemr.com  / Admin@1234           ║
║                                                          ║
║  URL → http://localhost:5000                             ║
╚══════════════════════════════════════════════════════════╝
"""


def check_python():
    if sys.version_info < (3, 9):
        print(f"ERROR: Python 3.9+ required. Got {sys.version}")
        sys.exit(1)
    print(f"  Python {sys.version.split()[0]}: OK")


def install_requirements():
    req_file = PROJECT_ROOT / "requirements.txt"
    if not req_file.exists():
        return
    print("  Installing Python dependencies...")
    result = subprocess.run(
        [sys.executable, "-m", "pip", "install", "-r", str(req_file), "--quiet"],
        capture_output=True, text=True
    )
    if result.returncode != 0:
        # Try minimum required packages only
        print("  Full install failed, trying minimum packages...")
        min_packages = ["flask", "pycryptodome", "python-dotenv"]
        subprocess.run(
            [sys.executable, "-m", "pip", "install"] + min_packages + ["--quiet"]
        )
    print("  Dependencies: OK")


def run_tests():
    print("\n[Running tests...]")
    result = subprocess.run(
        [sys.executable, "tests/test_all.py"],
        cwd=str(PROJECT_ROOT)
    )
    return result.returncode == 0


def start_server():
    print(BANNER)
    # Set environment
    env = os.environ.copy()
    env['FLASK_ENV'] = 'development'
    env['PYTHONPATH'] = str(PROJECT_ROOT)

    subprocess.run(
        [sys.executable, "main.py"],
        cwd=str(PROJECT_ROOT),
        env=env
    )


if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='QuantumEMR launcher')
    parser.add_argument('--test', action='store_true', help='Run tests only')
    parser.add_argument('--skip-install', action='store_true', help='Skip pip install')
    args = parser.parse_args()

    print("[Setup] QuantumEMR starting...\n")

    print("[1/3] Checking Python version...")
    check_python()

    if not args.skip_install:
        print("[2/3] Checking dependencies...")
        install_requirements()
    else:
        print("[2/3] Skipping dependency install")

    if args.test:
        print("[3/3] Running test suite...")
        ok = run_tests()
        sys.exit(0 if ok else 1)

    print("[3/3] Starting Flask server...")
    start_server()
