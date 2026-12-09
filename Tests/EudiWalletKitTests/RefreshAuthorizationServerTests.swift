import Testing
import Foundation
import OpenID4VCI
@testable import EudiWalletKit

@Suite("Refresh authorization server")
struct RefreshAuthorizationServerTests {

	private let defaultServer = URL(string: "https://issuer.example/issuers/playground")!
	private let offerServer = URL(string: "https://issuer.example/issuers/playground/authorization-servers/name")!

	@Test func storedServer_IsUsedWhenAdvertised() {
		let server = OpenId4VciService.refreshAuthorizationServer(stored: offerServer, advertised: [defaultServer, offerServer])
		#expect(server == offerServer)
	}

	@Test func storedServer_MatchesIgnoringTrailingSlash() {
		let stored = URL(string: offerServer.absoluteString + "/")!
		let server = OpenId4VciService.refreshAuthorizationServer(stored: stored, advertised: [defaultServer, offerServer])
		#expect(server == offerServer)
	}

	@Test func storedServerNotAdvertised_FallsBackToFirst() {
		let server = OpenId4VciService.refreshAuthorizationServer(stored: URL(string: "https://other.example/as")!, advertised: [defaultServer, offerServer])
		#expect(server == defaultServer)
	}

	@Test func noStoredServer_FallsBackToFirst() {
		#expect(OpenId4VciService.refreshAuthorizationServer(stored: nil, advertised: [defaultServer, offerServer]) == defaultServer)
	}

	@Test func noAdvertisedServers_IsNil() {
		#expect(OpenId4VciService.refreshAuthorizationServer(stored: offerServer, advertised: nil) == nil)
		#expect(OpenId4VciService.refreshAuthorizationServer(stored: offerServer, advertised: []) == nil)
	}

	@Test func authorizedRequestData_KeepsTheAuthorizationServer() throws {
		let authorized = AuthorizedRequest(accessToken: try IssuanceAccessToken(accessToken: "at", tokenType: .bearer), refreshToken: try IssuanceRefreshToken(refreshToken: "rt"), credentialIdentifiers: nil, timeStamp: 0, dPopNonce: nil, grantType: nil)
		let data = try JSONEncoder().encode(AuthorizedRequestData(from: authorized, authorizationServer: offerServer))
		let decoded = try JSONDecoder().decode(AuthorizedRequestData.self, from: data)
		#expect(decoded.authorizationServer == offerServer)
	}

	@Test func authorizedRequestData_StoredWithoutServer_DecodesAsNil() throws {
		let authorized = AuthorizedRequest(accessToken: try IssuanceAccessToken(accessToken: "at", tokenType: .bearer), refreshToken: nil, credentialIdentifiers: nil, timeStamp: 0, dPopNonce: nil, grantType: nil)
		var json = try #require(try JSONSerialization.jsonObject(with: JSONEncoder().encode(AuthorizedRequestData(from: authorized))) as? [String: Any])
		json.removeValue(forKey: "authorizationServer")
		json.removeValue(forKey: "dpopKeySource")
		let decoded = try JSONDecoder().decode(AuthorizedRequestData.self, from: JSONSerialization.data(withJSONObject: json))
		#expect(decoded.authorizationServer == nil)
		#expect(decoded.dpopKeySource == nil)
	}

	@Test(arguments: [DPoPKeySource.configuration, .credentialSecureArea])
	func authorizedRequestData_KeepsTheDPoPKeySource(source: DPoPKeySource) throws {
		let authorized = AuthorizedRequest(accessToken: try IssuanceAccessToken(accessToken: "at", tokenType: .dpop), refreshToken: try IssuanceRefreshToken(refreshToken: "rt"), credentialIdentifiers: nil, timeStamp: 0, dPopNonce: nil, grantType: nil)
		let data = try JSONEncoder().encode(AuthorizedRequestData(from: authorized, dpopKeySource: source))
		#expect(try JSONDecoder().decode(AuthorizedRequestData.self, from: data).dpopKeySource == source)
	}
}
