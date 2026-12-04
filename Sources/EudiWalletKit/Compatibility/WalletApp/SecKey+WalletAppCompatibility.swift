//
//  SecKey+WalletAppCompatibility.swift
//  EudiWalletKit
//

import Foundation
import Security

extension SecKey {

	static func createSecureEnclaveKey(bits: Int, keyId: String) throws -> SecKey {
		var error: Unmanaged<CFError>?
		guard let accessControl = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, &error) else {
			throw error!.takeRetainedValue() as Error
		}
		let attributes: [String: Any] = [
			kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
			kSecAttrKeySizeInBits as String: bits,
			kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
			kSecPrivateKeyAttrs as String: [
				kSecAttrIsPermanent as String: true,
				kSecAttrApplicationTag as String: Data(keyId.utf8),
				kSecAttrAccessControl as String: accessControl,
			],
		]
		guard let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) else {
			throw error!.takeRetainedValue() as Error
		}
		return key
	}
}
