// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "./UserRegistry.sol";

/**
 * @title PrescriptionStore
 * @dev Immutable on-chain registry of prescriptions.
 *      Only metadata and cryptographic hashes are stored on-chain.
 *      Encrypted EMR blobs live off-chain (IPFS / storage layer).
 *
 * Security model:
 *   1. Doctor encrypts prescription with patient's Kyber public key
 *   2. Encrypted blob stored off-chain; SHA3-256 hash stored here
 *   3. Patient can access via their private key
 *   4. Third-party access via patient-authorized proxy re-encryption
 */
contract PrescriptionStore {

    struct Prescription {
        bytes32 id;              // Unique prescription ID (keccak256)
        string patientId;        // Application user ID
        string doctorId;         // Application user ID
        address patientWallet;
        address doctorWallet;
        string dataHash;         // SHA3-256 of encrypted blob
        string ciphertextCid;    // IPFS CID or storage reference
        string kyberCiphertext;  // Kyber ciphertext for key recovery
        uint256 createdAt;
        bool revoked;
    }

    struct AppointmentRecord {
        bytes32 id;
        string patientId;
        string doctorId;
        address patientWallet;
        address doctorWallet;
        uint256 scheduledAt;
        bool confirmed;
        bool completed;
        string kyberExchangeData; // Ciphertext from key exchange
    }

    // Storage
    mapping(bytes32 => Prescription) public prescriptions;
    mapping(address => bytes32[]) public patientPrescriptions;
    mapping(address => bytes32[]) public doctorPrescriptions;

    mapping(bytes32 => AppointmentRecord) public appointments;
    mapping(address => bytes32[]) public patientAppointments;
    mapping(address => bytes32[]) public doctorAppointments;

    // Audit log
    struct AuditEntry {
        bytes32 resourceId;
        address actor;
        string action;
        uint256 timestamp;
    }
    AuditEntry[] public auditLog;

    // Reference to UserRegistry
    UserRegistry public userRegistry;

    // Events
    event PrescriptionCreated(
        bytes32 indexed rxId,
        address indexed patient,
        address indexed doctor,
        string dataHash,
        uint256 timestamp
    );
    event PrescriptionRevoked(bytes32 indexed rxId, uint256 timestamp);
    event PrescriptionAccessed(bytes32 indexed rxId, address indexed by, uint256 timestamp);
    event AppointmentCreated(bytes32 indexed apptId, address patient, address doctor, uint256 timestamp);
    event AppointmentConfirmed(bytes32 indexed apptId, string kyberData, uint256 timestamp);
    event AppointmentCompleted(bytes32 indexed apptId, uint256 timestamp);

    modifier onlyDoctor() {
        require(
            userRegistry.registered(msg.sender) &&
            uint8(userRegistry.users(msg.sender).role) == 2,
            "Only doctors"
        );
        _;
    }

    modifier onlyPatient() {
        require(
            userRegistry.registered(msg.sender) &&
            uint8(userRegistry.users(msg.sender).role) == 1,
            "Only patients"
        );
        _;
    }

    constructor(address _userRegistry) {
        userRegistry = UserRegistry(_userRegistry);
    }

    /**
     * @dev Doctor creates a prescription on-chain.
     *      Encrypted data lives off-chain; only the hash is stored here.
     */
    function createPrescription(
        address patientWallet,
        string calldata patientId,
        string calldata dataHash,
        string calldata ciphertextCid,
        string calldata kyberCiphertext
    ) external onlyDoctor returns (bytes32) {
        require(userRegistry.registered(patientWallet), "Patient not registered");

        UserRegistry.User memory doctor = userRegistry.getUser(msg.sender);
        UserRegistry.User memory patient = userRegistry.getUser(patientWallet);

        bytes32 rxId = keccak256(abi.encodePacked(
            patientWallet, msg.sender, dataHash, block.timestamp
        ));

        prescriptions[rxId] = Prescription({
            id: rxId,
            patientId: patientId,
            doctorId: doctor.userId,
            patientWallet: patientWallet,
            doctorWallet: msg.sender,
            dataHash: dataHash,
            ciphertextCid: ciphertextCid,
            kyberCiphertext: kyberCiphertext,
            createdAt: block.timestamp,
            revoked: false
        });

        patientPrescriptions[patientWallet].push(rxId);
        doctorPrescriptions[msg.sender].push(rxId);

        _log(rxId, msg.sender, "CREATE_PRESCRIPTION");
        emit PrescriptionCreated(rxId, patientWallet, msg.sender, dataHash, block.timestamp);
        return rxId;
    }

    /**
     * @dev Patient books an appointment with a doctor.
     */
    function bookAppointment(address doctorWallet, uint256 scheduledAt)
        external onlyPatient returns (bytes32) {
        require(userRegistry.registered(doctorWallet), "Doctor not registered");

        UserRegistry.User memory patient = userRegistry.getUser(msg.sender);
        UserRegistry.User memory doctor = userRegistry.getUser(doctorWallet);

        bytes32 apptId = keccak256(abi.encodePacked(
            msg.sender, doctorWallet, scheduledAt, block.timestamp
        ));

        appointments[apptId] = AppointmentRecord({
            id: apptId,
            patientId: patient.userId,
            doctorId: doctor.userId,
            patientWallet: msg.sender,
            doctorWallet: doctorWallet,
            scheduledAt: scheduledAt,
            confirmed: false,
            completed: false,
            kyberExchangeData: ''
        });

        patientAppointments[msg.sender].push(apptId);
        doctorAppointments[doctorWallet].push(apptId);

        _log(apptId, msg.sender, "BOOK_APPOINTMENT");
        emit AppointmentCreated(apptId, msg.sender, doctorWallet, block.timestamp);
        return apptId;
    }

    /**
     * @dev Doctor confirms appointment and stores Kyber exchange data.
     */
    function confirmAppointment(bytes32 apptId, string calldata kyberData) external onlyDoctor {
        AppointmentRecord storage appt = appointments[apptId];
        require(appt.doctorWallet == msg.sender, "Not your appointment");
        require(!appt.confirmed, "Already confirmed");

        appt.confirmed = true;
        appt.kyberExchangeData = kyberData;

        _log(apptId, msg.sender, "CONFIRM_APPOINTMENT");
        emit AppointmentConfirmed(apptId, kyberData, block.timestamp);
    }

    /**
     * @dev Mark appointment as completed after prescription issued.
     */
    function completeAppointment(bytes32 apptId) external onlyDoctor {
        AppointmentRecord storage appt = appointments[apptId];
        require(appt.doctorWallet == msg.sender, "Not your appointment");
        require(appt.confirmed, "Not confirmed");
        appt.completed = true;
        emit AppointmentCompleted(apptId, block.timestamp);
    }

    /**
     * @dev Get all prescription IDs for a patient.
     */
    function getPatientPrescriptions(address patient) external view returns (bytes32[] memory) {
        return patientPrescriptions[patient];
    }

    /**
     * @dev Get all appointment IDs for a doctor.
     */
    function getDoctorAppointments(address doctor) external view returns (bytes32[] memory) {
        return doctorAppointments[doctor];
    }

    /**
     * @dev Log an access event (for audit trail).
     */
    function logAccess(bytes32 resourceId, string calldata action) external {
        require(userRegistry.registered(msg.sender), "Not registered");
        _log(resourceId, msg.sender, action);
        emit PrescriptionAccessed(resourceId, msg.sender, block.timestamp);
    }

    /**
     * @dev Revoke a prescription (doctor or admin).
     */
    function revokePrescription(bytes32 rxId) external {
        Prescription storage rx = prescriptions[rxId];
        require(
            rx.doctorWallet == msg.sender ||
            msg.sender == userRegistry.admin(),
            "Not authorized"
        );
        rx.revoked = true;
        _log(rxId, msg.sender, "REVOKE_PRESCRIPTION");
        emit PrescriptionRevoked(rxId, block.timestamp);
    }

    /**
     * @dev Internal audit log.
     */
    function _log(bytes32 resourceId, address actor, string memory action) internal {
        auditLog.push(AuditEntry({
            resourceId: resourceId,
            actor: actor,
            action: action,
            timestamp: block.timestamp
        }));
    }

    /**
     * @dev Get audit log length.
     */
    function auditLogLength() external view returns (uint256) {
        return auditLog.length;
    }
}
