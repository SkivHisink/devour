import Foundation
import Security

/// One-use, cross-process handoff reader. The main app writes one RBPH0001
/// payload under a random non-secret activation identifier. The extension
/// copies and deletes that exact item before parsing it.
enum DevourTunnelHandoffKeychain {
    private static let accessGroupInfoKey = "DevourKeychainAccessGroup"
    private static let serviceInfoKey = "DevourTunnelHandoffService"
    private static let attemptIdentifierLength = 32

    static func consumeOwned(activationAttemptId: String) -> Data? {
        guard validAttemptIdentifier(activationAttemptId),
              let accessGroup = Bundle.main.object(
                    forInfoDictionaryKey: accessGroupInfoKey) as? String,
              !accessGroup.isEmpty,
              let service = Bundle.main.object(
                    forInfoDictionaryKey: serviceInfoKey) as? String,
              !service.isEmpty else {
            return nil
        }

        var query: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: activationAttemptId,
            kSecAttrAccessGroup: accessGroup,
            kSecAttrSynchronizable: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain: kCFBooleanTrue as Any,
            kSecMatchLimit: kSecMatchLimitOne,
            kSecReturnData: kCFBooleanTrue as Any
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result)
                == errSecSuccess,
              var payload = result as? Data else {
            return nil
        }

        query.removeValue(forKey: kSecMatchLimit)
        query.removeValue(forKey: kSecReturnData)
        guard SecItemDelete(query as CFDictionary) == errSecSuccess else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }
        return payload
    }

    private static func validAttemptIdentifier(_ value: String) -> Bool {
        guard value.utf8.count == attemptIdentifierLength else {
            return false
        }
        return value.utf8.allSatisfy {
            ($0 >= 48 && $0 <= 57) ||
            ($0 >= 97 && $0 <= 102)
        }
    }
}
