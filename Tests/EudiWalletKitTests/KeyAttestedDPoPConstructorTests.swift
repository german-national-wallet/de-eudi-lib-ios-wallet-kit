import Foundation
import MdocDataModel18013
import OpenID4VCI
import Testing
import WalletStorage
@preconcurrency import JOSESwift
@testable import EudiWalletKit

@Suite("Key attested DPoP proofs")
struct KeyAttestedDPoPConstructorTests {

	private static let authorizationServerNonce = "as-nonce"
	private static let accessToken = "access-token"

	@Test func tokenRequestProofCarriesTheKeyAttestation() async throws {
		let key = try AttestedKey()
		let constructor = try await attachedConstructor(for: key, authorizationServerNonce: Self.authorizationServerNonce)

		let claims = try await tokenRequestClaims(constructor)

		#expect(claims["key_attestation"] as? String == key.attestation)
		#expect(claims["nonce"] as? String == Self.authorizationServerNonce)
		#expect(claims["ath"] == nil)
	}

	@Test(arguments: ["credential", "deferred_credential", "notification"])
	func accessTokenRequestProofOmitsTheKeyAttestation(path: String) async throws {
		let key = try AttestedKey()
		let constructor = try await attachedConstructor(for: key, authorizationServerNonce: Self.authorizationServerNonce)
		let accessToken = try IssuanceAccessToken(accessToken: Self.accessToken, tokenType: .dpop)
		let endpoint = try #require(URL(string: "https://issuer.example/\(path)"))

		let headers = try await accessToken.dPoPOrBearerAuthorizationHeader(dpopConstructor: constructor, dPopNonce: nil, endpoint: endpoint)
		let claims = try claims(of: try #require(headers["DPoP"]))

		#expect(claims["key_attestation"] == nil)
		#expect(claims["ath"] != nil)
		#expect(claims["htu"] as? String == endpoint.absoluteString)
	}

	@Test func refreshTokenRequestProofOmitsAnAvailableKeyAttestation() async throws {
		let key = try AttestedKey()
		let constructor = try await attachedConstructor(for: key, authorizationServerNonce: nil)

		let claims = try await tokenRequestClaims(constructor)

		#expect(claims["key_attestation"] == nil)
	}

	private func attachedConstructor(for key: AttestedKey, authorizationServerNonce: String?) async throws -> DPoPConstructorType {
		let service = try makeService(provider: AttestationProvider(attestation: key.attestation))
		let constructor = DPoPConstructor(algorithm: JWSAlgorithm(.ES256), jwk: key.jwk, privateKey: .secKey(key.privateKey))
		return try #require(await service.attachKeyAttestation(to: constructor, authorizationServerNonce: authorizationServerNonce))
	}

	private func tokenRequestClaims(_ constructor: DPoPConstructorType) async throws -> [String: Any] {
		let endpoint = try #require(URL(string: "https://issuer.example/token"))
		return try claims(of: await constructor.jwt(endpoint: endpoint, accessToken: nil, nonce: Nonce(value: Self.authorizationServerNonce)))
	}

	private func claims(of proof: String) throws -> [String: Any] {
		let payload = try JWS(compactSerialization: proof).payload.data()
		return try #require(try JSONSerialization.jsonObject(with: payload) as? [String: Any])
	}

	private func makeService(provider: AttestationProvider) throws -> OpenId4VciService {
		let storageService = TestDataStorageService()
		#if canImport(EudiEtsi1196x2)
		let trust = TrustConfiguration(trustSource: ReferenceTrustTestFixtures.trustSource)
		#else
		let trust = TrustConfiguration(rootIaca: [])
		#endif
		return try OpenId4VciService(
			uiCulture: nil,
			config: OpenId4VciConfiguration(
				credentialIssuerURL: "https://issuer.example",
				keyAttestationsConfig: KeyAttestationConfiguration(walletAttestationsProvider: provider)
			),
			networking: TestNetworking(metadata: Data()),
			storage: StorageManager(storageService: storageService),
			storageService: storageService,
			trustConfig: trust,
			localAuthenticationContext: ThreadSafeAuthContext()
		)
	}
}

private struct AttestedKey {
	let privateKey: SecKey
	let jwk: ECPublicKey
	let attestation: String

	init() throws {
		privateKey = try KeyController.generateECDHPrivateKey()
		jwk = try ECPublicKey(publicKey: try #require(SecKeyCopyPublicKey(privateKey)))
		let header = try JWSHeader(parameters: ["typ": KeyAttestationJWT.keyAttestationJWTType, "alg": "ES256"])
		let payload = Payload(try JSONSerialization.data(withJSONObject: [
			"iat": 1_700_000_000,
			"attested_keys": [["kty": "EC", "crv": "P-256", "x": jwk.x, "y": jwk.y]]
		]))
		let signer = try #require(Signer(signatureAlgorithm: .ES256, key: privateKey))
		attestation = try JWS(header: header, payload: payload, signer: signer).compactSerializedString
	}
}

private struct AttestationProvider: WalletAttestationsProvider {
	let attestation: String

	func getWalletAttestation(signingKey: SigningKeyProxy) async throws -> String { throw Unused() }
	func getKeysAttestation(keys: [any JWK], nonce: String?) async throws -> String { attestation }

	struct Unused: Error {}
}
