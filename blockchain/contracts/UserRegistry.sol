// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title UserRegistry
 * @dev Manages patient and doctor registration on the blockchain.
 *      Stores quantum-safe public keys (Kyber + FALCON) on-chain.
 *      All sensitive EMR data is stored off-chain (encrypted).
 */
contract UserRegistry {

    enum Role { NONE, PATIENT, DOCTOR, ADMIN }

    struct User {
        address wallet;
        string userId;           // Application-level UUID
        string name;
        Role role;
        string kyberPublicKey;   // CRYSTALS-Kyber public key (base64)
        string falconVerifyKey;  // FALCON verify key (base64)
        uint256 registeredAt;
        bool active;
    }

    // Mappings
    mapping(address => User) public users;
    mapping(string => address) public userIdToAddress;
    mapping(address => bool) public registered;

    // Access control relationships: patient => doctor => authorized
    mapping(address => mapping(address => bool)) public accessGrants;

    // Re-encryption keys: patient => doctor => rk_hash
    mapping(address => mapping(address => string)) public reEncryptionKeys;

    // Events
    event UserRegistered(address indexed wallet, string userId, Role role, uint256 timestamp);
    event UserDeactivated(address indexed wallet, uint256 timestamp);
    event AccessGranted(address indexed patient, address indexed doctor, uint256 timestamp);
    event AccessRevoked(address indexed patient, address indexed doctor, uint256 timestamp);
    event ReEncryptionKeySet(address indexed patient, address indexed doctor, uint256 timestamp);

    // Admin
    address public admin;

    modifier onlyAdmin() {
        require(msg.sender == admin, "Only admin");
        _;
    }

    modifier onlyRegistered() {
        require(registered[msg.sender], "Not registered");
        _;
    }

    modifier onlyPatient() {
        require(users[msg.sender].role == Role.PATIENT, "Only patients");
        _;
    }

    constructor() {
        admin = msg.sender;
    }

    /**
     * @dev Register a new user (patient or doctor).
     * @param userId Application UUID
     * @param name Display name
     * @param role 1 = PATIENT, 2 = DOCTOR
     * @param kyberPK CRYSTALS-Kyber public key
     * @param falconVK FALCON verification key
     */
    function register(
        string calldata userId,
        string calldata name,
        uint8 role,
        string calldata kyberPK,
        string calldata falconVK
    ) external {
        require(!registered[msg.sender], "Already registered");
        require(role == 1 || role == 2, "Invalid role");
        require(bytes(userId).length > 0, "Empty userId");
        require(bytes(name).length > 0, "Empty name");
        require(userIdToAddress[userId] == address(0), "UserId taken");

        users[msg.sender] = User({
            wallet: msg.sender,
            userId: userId,
            name: name,
            role: Role(role),
            kyberPublicKey: kyberPK,
            falconVerifyKey: falconVK,
            registeredAt: block.timestamp,
            active: true
        });

        userIdToAddress[userId] = msg.sender;
        registered[msg.sender] = true;

        emit UserRegistered(msg.sender, userId, Role(role), block.timestamp);
    }

    /**
     * @dev Get user info by wallet address.
     */
    function getUser(address wallet) external view returns (User memory) {
        require(registered[wallet], "User not found");
        return users[wallet];
    }

    /**
     * @dev Get user info by application userId.
     */
    function getUserById(string calldata userId) external view returns (User memory) {
        address wallet = userIdToAddress[userId];
        require(wallet != address(0), "User not found");
        return users[wallet];
    }

    /**
     * @dev Patient grants a doctor access to their records.
     *      Also stores a re-encryption key hash for proxy re-encryption.
     */
    function grantAccess(address doctorWallet, string calldata reEncryptionKeyHash) external onlyPatient {
        require(registered[doctorWallet], "Doctor not registered");
        require(users[doctorWallet].role == Role.DOCTOR, "Not a doctor");

        accessGrants[msg.sender][doctorWallet] = true;
        reEncryptionKeys[msg.sender][doctorWallet] = reEncryptionKeyHash;

        emit AccessGranted(msg.sender, doctorWallet, block.timestamp);
        emit ReEncryptionKeySet(msg.sender, doctorWallet, block.timestamp);
    }

    /**
     * @dev Patient revokes doctor's access.
     */
    function revokeAccess(address doctorWallet) external onlyPatient {
        accessGrants[msg.sender][doctorWallet] = false;
        delete reEncryptionKeys[msg.sender][doctorWallet];
        emit AccessRevoked(msg.sender, doctorWallet, block.timestamp);
    }

    /**
     * @dev Check if doctor has access to patient's records.
     */
    function hasAccess(address patientWallet, address doctorWallet) external view returns (bool) {
        return accessGrants[patientWallet][doctorWallet];
    }

    /**
     * @dev Get re-encryption key hash.
     */
    function getReEncryptionKey(address patientWallet, address doctorWallet)
        external view returns (string memory) {
        require(accessGrants[patientWallet][doctorWallet], "Access not granted");
        return reEncryptionKeys[patientWallet][doctorWallet];
    }

    /**
     * @dev Deactivate a user account (admin only).
     */
    function deactivateUser(address wallet) external onlyAdmin {
        require(registered[wallet], "User not found");
        users[wallet].active = false;
        emit UserDeactivated(wallet, block.timestamp);
    }
}
