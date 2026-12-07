import Foundation
import Security

public struct KeychainStore {
    public static let service = "MacSSH"

    public static func loadPassword(account: String) -> String? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
    }

    @discardableResult
    public static func savePassword(_ password: String, account: String) -> Bool {
        let data = Data(password.utf8)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]

        // SecItemUpdate rejects kSecAttrSynchronizable in attributesToUpdate;
        // keep it in `query` (and `newItem` for SecItemAdd) only.
        let updateAttributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let status = SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary)
        if status == errSecItemNotFound {
            var newItem = query
            newItem.merge(updateAttributes) { _, new in new }
            let addStatus = SecItemAdd(newItem as CFDictionary, nil)
            if addStatus == errSecDuplicateItem {
                return SecItemUpdate(query as CFDictionary, updateAttributes as CFDictionary) == errSecSuccess
            }
            return addStatus == errSecSuccess
        }
        return status == errSecSuccess
    }

    public static func deletePassword(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecAttrSynchronizable as String: false
        ]
        _ = SecItemDelete(query as CFDictionary)
    }
}

