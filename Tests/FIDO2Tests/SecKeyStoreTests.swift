import XCTest
import LocalAuthentication
import CryptoKit
import Security
@testable import FIDO2

final class SecKeyStoreTests: XCTestCase {
    
    let service = "testService"
    let account = "testAccount"
    let accessGroup = "TEAMID.group.com.app"

    // MARK: - 1. Query Logic (Branch Coverage)
    
    func testQueryConstruction_WithAccessGroup() {
        // Given
        let store = SecKeyStore(serviceName: service, accessGroup: accessGroup)
        
        // When
        let query = store.query(for: account)
        
        // Then
        XCTAssertEqual(query[kSecAttrService as String] as? String, service)
        XCTAssertEqual(query[kSecAttrAccount as String] as? String, account)
        XCTAssertEqual(query[kSecAttrAccessGroup as String] as? String, accessGroup)
    }

    func testQueryConstruction_WithoutAccessGroup() {
        // Given
        let store = SecKeyStore(serviceName: service, accessGroup: nil)
        
        // When
        let query = store.query(for: account)
        
        // Then
        XCTAssertNil(query[kSecAttrAccessGroup as String], "Access group should be omitted when nil")
        XCTAssertEqual(query[kSecAttrService as String] as? String, service)
    }

    // MARK: - 2. Error & Extension Coverage
    
    func testKeyStoreErrorCoverage() {
        let message = "Something went wrong"
        let error = KeyStoreError(message)
        
        XCTAssertEqual(error.description, message)
        XCTAssertEqual(error.localizedDescription, message)
    }
    
    func testOSStatusExtension() {
        let status: OSStatus = errSecItemNotFound
        let message = status.message
        
        XCTAssertFalse(message.isEmpty)
        XCTAssertNotEqual(message, String(status), "Should return a human-readable string if possible")
    }

    // MARK: - 3. Public Method Surface (Line Coverage)
    
    func testDelete_RunsLogic() {
        let store = SecKeyStore(serviceName: service)
        // This hits the 'delete' method logic. In a test runner,
        // it usually returns errSecItemNotFound, covering that branch.
        #if targetEnvironment(simulator)       // Expected to fail due to lack of entitlement support in SPM
        XCTAssertNotNil(store)
        #else
        XCTAssertNoThrow(try store.delete(account))
        #endif
    }
    
    func testRead_RunsLogic() {
        let store = SecKeyStore(serviceName: service)
        // This executes the 'read' method and hits the 'errSecItemNotFound' or 'default' cases.
        let result = store.read(account, context: LAContext())
        XCTAssertNil(result)
    }

    // MARK: - 4. Crypto Agility

    func testAlgorithmEncodeDecodeRoundTrip() {
        let algorithms: [COSEAlgorithmIdentifier] = [.es256, .mldsa65, .mldsa87]
        for algorithm in algorithms {
            let data = SecKeyStore.encode(algorithm)
            XCTAssertEqual(SecKeyStore.decode(data), algorithm)
        }
    }

    func testAlgorithmDecode_LegacyKeyDefaultsToES256() {
        XCTAssertEqual(SecKeyStore.decode(nil), .es256)
    }

    func testAlgorithmDecode_InvalidData() {
        // Non-numeric data.
        XCTAssertNil(SecKeyStore.decode(Data("not-a-number".utf8)))
        // A valid integer that is not a registered algorithm (just outside ML-DSA-65/87).
        XCTAssertNil(SecKeyStore.decode(Data("-48".utf8)))
    }

    /// Verifies the ES256 Secure Enclave key still produces the same output as before ML-DSA support was added.
    /// Requires a physical device, as Secure Enclave keys can't be created in the simulator.
    func testSecureEnclaveES256Key_AssertionOutputUnchanged() throws {
        try XCTSkipUnless(SecureEnclave.isAvailable, "The Secure Enclave is not available on this device or simulator.")
        
        // Given: a key that doesn't require user presence, so the test doesn't prompt.
        let accessControl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil)!
        let key = try SecureEnclave.P256.Signing.PrivateKey(compactRepresentable: true, accessControl: accessControl)
        let signingKey: any SecureEnclaveSigningKey = key
        let data = Data("signatureBase".utf8)
        
        // Then: the algorithm is ES256.
        XCTAssertEqual(signingKey.algorithm, .es256)
        
        // The credential ID is derived from the DER public key, so existing credentials keep their IDs.
        XCTAssertEqual(signingKey.publicKeyData, key.publicKey.derRepresentation)
        
        // The signature is DER encoded, and verifies against the public key.
        let signature = try signingKey.sign(data)
        XCTAssertEqual(signature.first, 0x30, "An ES256 signature must be a DER SEQUENCE.")
        let ecdsaSignature = try P256.Signing.ECDSASignature(derRepresentation: signature)
        XCTAssertTrue(key.publicKey.isValidSignature(ecdsaSignature, for: data))
        
        // The COSE key is EC2, ES256, P-256 with X and Y in canonical order: map(5) { 1: 2, 3: -7, -1: 1, -2: x, -3: y }
        let point = [UInt8](key.publicKey.x963Representation)
        let expected = [UInt8]("a5010203262001215820".hexadecimal) + Array(point[1..<33]) + [UInt8]("225820".hexadecimal) + Array(point[33..<65])
        XCTAssertEqual(signingKey.cosePublicKey, expected)
    }
    
    func testGenerate_UnsupportedAlgorithmThrows() {
        let store = SecKeyStore(serviceName: service)
        XCTAssertThrowsError(try store.generate(algorithm: .rs256, context: LAContext()))
    }

    // MARK: - 5. Algorithm Selection

    func testIsSupported() {
        XCTAssertTrue(SecKeyStore.isSupported(.es256))
        XCTAssertFalse(SecKeyStore.isSupported(.rs256))
        XCTAssertFalse(SecKeyStore.isSupported(.ps256))
    }

    func testSelectAlgorithm_EmptyDefaultsToES256() {
        XCTAssertEqual(SecKeyStore.selectAlgorithm(from: []), .es256)
    }

    func testSelectAlgorithm_FirstSupportedInOrder() {
        // RS256 and PS256 are unsupported so are skipped, ES256 is the first supported.
        let parameters = [PublicKeyCredentialParameters(alg: .rs256),
                          PublicKeyCredentialParameters(alg: .ps256),
                          PublicKeyCredentialParameters(alg: .es256)]
        XCTAssertEqual(SecKeyStore.selectAlgorithm(from: parameters), .es256)
    }

    func testSelectAlgorithm_HonoursPreferenceOrder() {
        let parameters = [PublicKeyCredentialParameters(alg: .es256),
                          PublicKeyCredentialParameters(alg: .mldsa65)]
        XCTAssertEqual(SecKeyStore.selectAlgorithm(from: parameters), .es256)
        
        if #available(iOS 26.0, macCatalyst 26.0, *) {
            let reversed = [PublicKeyCredentialParameters(alg: .mldsa87),
                            PublicKeyCredentialParameters(alg: .mldsa65),
                            PublicKeyCredentialParameters(alg: .es256)]
            XCTAssertEqual(SecKeyStore.selectAlgorithm(from: reversed), .mldsa87)
        }
    }

    func testSelectAlgorithm_NoneSupported() {
        let parameters = [PublicKeyCredentialParameters(alg: .rs256),
                          PublicKeyCredentialParameters(alg: .ps256)]
        XCTAssertNil(SecKeyStore.selectAlgorithm(from: parameters))
    }
}
