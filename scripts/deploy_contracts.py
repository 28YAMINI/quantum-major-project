"""
Deploy Smart Contracts to Ganache (Local Ethereum)
Run this after starting Ganache: ganache --port 7545

Usage:
    pip install py-solc-x web3
    python scripts/deploy_contracts.py
"""

import json
import sys
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).parent.parent
CONTRACTS_DIR = PROJECT_ROOT / "blockchain" / "contracts"
ARTIFACTS_DIR = PROJECT_ROOT / "blockchain" / "artifacts"
ARTIFACTS_DIR.mkdir(exist_ok=True)


def compile_and_deploy():
    try:
        from solcx import compile_files, install_solc, set_solc_version
        from web3 import Web3
    except ImportError:
        print("ERROR: Install dependencies first:")
        print("  pip install py-solc-x web3")
        sys.exit(1)

    # Install solc
    print("[1/4] Installing Solidity compiler...")
    install_solc('0.8.19')
    set_solc_version('0.8.19')

    # Connect to Ganache
    print("[2/4] Connecting to Ganache...")
    w3 = Web3(Web3.HTTPProvider('http://127.0.0.1:7545'))
    if not w3.is_connected():
        print("ERROR: Cannot connect to Ganache. Start it with: ganache --port 7545")
        sys.exit(1)

    accounts = w3.eth.accounts
    deployer = accounts[0]
    print(f"  Deployer: {deployer}")
    print(f"  Balance : {w3.from_wei(w3.eth.get_balance(deployer), 'ether')} ETH")

    # Compile contracts
    print("[3/4] Compiling contracts...")
    compiled = compile_files(
        [str(CONTRACTS_DIR / "UserRegistry.sol"),
         str(CONTRACTS_DIR / "PrescriptionStore.sol")],
        output_values=['abi', 'bin'],
        solc_version='0.8.19',
        import_remappings=[f"@={CONTRACTS_DIR}"]
    )

    # Deploy UserRegistry
    print("[4/4] Deploying contracts...")
    ur_key = [k for k in compiled.keys() if 'UserRegistry' in k][0]
    ur_abi = compiled[ur_key]['abi']
    ur_bin = compiled[ur_key]['bin']

    UR = w3.eth.contract(abi=ur_abi, bytecode=ur_bin)
    tx_hash = UR.constructor().transact({'from': deployer, 'gas': 3000000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    ur_address = receipt.contractAddress
    print(f"  UserRegistry deployed at: {ur_address}")

    # Deploy PrescriptionStore
    ps_key = [k for k in compiled.keys() if 'PrescriptionStore' in k][0]
    ps_abi = compiled[ps_key]['abi']
    ps_bin = compiled[ps_key]['bin']

    PS = w3.eth.contract(abi=ps_abi, bytecode=ps_bin)
    tx_hash = PS.constructor(ur_address).transact({'from': deployer, 'gas': 5000000})
    receipt = w3.eth.wait_for_transaction_receipt(tx_hash)
    ps_address = receipt.contractAddress
    print(f"  PrescriptionStore deployed at: {ps_address}")

    # Save artifacts
    artifacts = {
        'UserRegistry': {'address': ur_address, 'abi': ur_abi},
        'PrescriptionStore': {'address': ps_address, 'abi': ps_abi}
    }
    with open(ARTIFACTS_DIR / "deployed.json", 'w') as f:
        json.dump(artifacts, f, indent=2)

    # Write .env update
    env_update = f"""
# Add these to your .env file:
BLOCKCHAIN_MODE=live
CONTRACT_USER_REGISTRY={ur_address}
CONTRACT_PRESCRIPTION_STORE={ps_address}
GANACHE_URL=http://127.0.0.1:7545
"""
    print(env_update)
    with open(ARTIFACTS_DIR / "env_update.txt", 'w') as f:
        f.write(env_update)

    print("✓ Deployment complete! See blockchain/artifacts/deployed.json")


if __name__ == '__main__':
    compile_and_deploy()
