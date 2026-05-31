import shutil, pathlib, sys, os

PROJECT = pathlib.Path(__file__).parent

def reset():
    # Delete everything — db, blockchain, sessions, encrypted data, flask secret
    targets = [
        PROJECT / "data",
        PROJECT / "storage" / "encrypted_data",
    ]
    for t in targets:
        if t.exists():
            shutil.rmtree(t)
            print(f"  Deleted: {t}")

    # Hunt for any stray db or json files
    for root, dirs, files in os.walk(PROJECT):
        dirs[:] = [d for d in dirs if d not in
                   ('venv','__pycache__','.git','node_modules')]
        for fname in files:
            if fname.endswith('.db') or fname == 'blockchain_state.json' \
               or fname == 'flask_secret.txt':
                fp = pathlib.Path(root) / fname
                fp.unlink()
                print(f"  Deleted: {fp.relative_to(PROJECT)}")

    # Recreate empty dirs
    (PROJECT / "data").mkdir(parents=True, exist_ok=True)
    (PROJECT / "storage" / "encrypted_data").mkdir(parents=True, exist_ok=True)

    print("\nAll data cleared — including Flask secret key.")
    print("All browser sessions are now invalid.")
    print("Run:  python main.py\n")

if __name__ == "__main__":
    print("="*50)
    print("QuantumEMR Full Reset")
    print("="*50)
    if "--yes" in sys.argv or \
       input("Delete ALL data including sessions? (yes/no): ").strip().lower() == "yes":
        reset()
    else:
        print("Cancelled.")
