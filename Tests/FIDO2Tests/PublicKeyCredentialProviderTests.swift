//
// Copyright contributors to the IBM Verify FIDO2 SDK for iOS project
//

import XCTest
@testable import FIDO2

class PublicKeyCredentialProviderTests: XCTestCase {
    var error: Error?
    var expectation: XCTestExpectation?
    var errorCallbackCount = 0
    var attestationCallbackCount = 0
    
    override func setUpWithError() throws {
        // Put setup code here. This method is called before the invocation of each test method in the class.
    }

    override func tearDownWithError() throws {
        // Put teardown code here. This method is called after the invocation of each test method in the class.
    }

    func testCreateThrow0() throws {
        // Given
        guard let url = Bundle.module.url(forResource: "ISVA.Attestation.Options", withExtension: "json", subdirectory: "Files") else {
            XCTFail("Missing file: ISVA.Attestation.Options.json")
            return
        }
        
        // When
        let data = try Data(contentsOf: url)
        let decoder = JSONDecoder()
        let options = try! decoder.decode(PublicKeyCredentialCreationOptions.self, from: data)
        
        XCTAssertNotNil(options)
        
        // Then
        self.expectation = expectation(description: "Testing request errors.")
        
        let provider = PublicKeyCredentialProvider()
        provider.delegate = self
        provider.createCredentialAttestationRequest(options: options)
    
        waitForExpectations(timeout: 1)
        
        let result = try XCTUnwrap(error)
        XCTAssertNotNil(result)
    }
}

extension PublicKeyCredentialProviderTests {
    func testCreateUnsupportedAlgorithms() throws {
        // Given
        let options = PublicKeyCredentialCreationOptions(
            rp: PublicKeyCredentialRpEntity(name: "mydomain.com"),
            user: PublicKeyCredentialUserEntity(id: "JohnD", displayName: "John Doe", name: "JohnD"),
            challenge: UUID().uuidString,
            authenticatorSelection: AuthenticatorSelectionCriteria(),
            pubKeyCredParams: [PublicKeyCredentialParameters(alg: .rs256)])
        
        // When
        self.expectation = expectation(description: "Unsupported algorithms.")
        let provider = PublicKeyCredentialProvider()
        provider.delegate = self
        provider.createCredentialAttestationRequest(options: options)
        waitForExpectations(timeout: 1)
        
        // Then
        let result = try XCTUnwrap(error)
        XCTAssertEqual(result as? PublicKeyCredentialError, PublicKeyCredentialError.general(message: "None of the requested public key algorithms are supported."))
    }
    
    func testCreateIndirectAttestationCompletesOnce() throws {
        // Given
        let options = PublicKeyCredentialCreationOptions(
            rp: PublicKeyCredentialRpEntity(name: "mydomain.com"),
            user: PublicKeyCredentialUserEntity(id: "JohnD", displayName: "John Doe", name: "JohnD"),
            challenge: UUID().uuidString,
            authenticatorSelection: AuthenticatorSelectionCriteria(),
            attestation: .indirect)
        
        // When
        let provider = PublicKeyCredentialProvider()
        provider.delegate = self
        provider.createCredentialAttestationRequest(options: options)
        
        // Then
        // The request is synchronous, so all callbacks have fired by now.
        XCTAssertEqual(errorCallbackCount, 1)
        XCTAssertEqual(attestationCallbackCount, 0)
        XCTAssertEqual(error as? PublicKeyCredentialError, PublicKeyCredentialError.general(message: "Invalid attestion statement option provided."))
    }
    
    func testCreateDirectAttestationWithNoneStatementProviderCompletesOnce() throws {
        // Given
        let options = PublicKeyCredentialCreationOptions(
            rp: PublicKeyCredentialRpEntity(name: "mydomain.com"),
            user: PublicKeyCredentialUserEntity(id: "JohnD", displayName: "John Doe", name: "JohnD"),
            challenge: UUID().uuidString,
            authenticatorSelection: AuthenticatorSelectionCriteria(),
            attestation: .direct)
        
        // When
        let provider = PublicKeyCredentialProvider()
        provider.delegate = self
        provider.createCredentialAttestationRequest(statementProvider: NoneAttestation(), options: options)
        
        // Then
        XCTAssertEqual(errorCallbackCount, 1)
        XCTAssertEqual(attestationCallbackCount, 0)
        XCTAssertEqual(error as? PublicKeyCredentialError, PublicKeyCredentialError.general(message: "Invalid attestion statement option provided."))
    }
    
    func testCreateUserVerificationDiscouragedCompletesOnce() throws {
        // Given
        let options = PublicKeyCredentialCreationOptions(
            rp: PublicKeyCredentialRpEntity(name: "mydomain.com"),
            user: PublicKeyCredentialUserEntity(id: "JohnD", displayName: "John Doe", name: "JohnD"),
            challenge: UUID().uuidString,
            authenticatorSelection: AuthenticatorSelectionCriteria(userVerification: .discouraged))
        
        // When
        let provider = PublicKeyCredentialProvider()
        provider.delegate = self
        provider.createCredentialAttestationRequest(options: options)
        
        // Then
        XCTAssertEqual(errorCallbackCount, 1)
        XCTAssertEqual(attestationCallbackCount, 0)
        XCTAssertEqual(error as? PublicKeyCredentialError, PublicKeyCredentialError.general(message: "User verification 'discouraged' not supported."))
    }
}

extension PublicKeyCredentialProviderTests: PublicKeyCredentialDelegate {
    func publicKeyCredential(provider: PublicKeyCredentialProvider, didCompleteWithError error: Error) {
        self.error = error
        errorCallbackCount += 1
        expectation?.fulfill()
        expectation = nil
    }
    
    func publicKeyCredential(provider: PublicKeyCredentialProvider, didCompleteWithAssertion result: PublicKeyCredential<AuthenticatorAssertionResponse>) {
        
        expectation?.fulfill()
        expectation = nil
    }
    
    func publicKeyCredential(provider: PublicKeyCredentialProvider, didCompleteWithAttestation result: PublicKeyCredential<AuthenticatorAttestationResponse>) {
        attestationCallbackCount += 1
        expectation?.fulfill()
        expectation = nil
    }
}
