import Foundation
import Security

typealias Fields = [String: Any]
func core(_ op: String, _ input: String = "") -> Fields {
    let result = ph_command(op, input)!
    defer { ph_free(result) }
    return (try? JSONSerialization.jsonObject(with: Data(String(cString: result).utf8)) as? Fields) ?? ["error":"invalid"]
}

enum Device {
    static var query: Fields {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrService as String: "PortHub",
         kSecAttrAccount as String: "phone",
         kSecAttrAccessGroup as String: Bundle.main.object(forInfoDictionaryKey: "SharedKeychain") as! String]
    }
    static func read() throws -> Data? {
        var q = query
        q[kSecReturnData as String] = true
        var value: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &value)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = value as? Data else { throw Failure.storage }
        return data
    }
    static func save(_ profile: Fields) throws {
        var q = query
        q[kSecValueData as String] = try JSONSerialization.data(withJSONObject: profile)
        q[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
        guard SecItemAdd(q as CFDictionary, nil) == errSecSuccess else { throw Failure.storage }
    }
    static func remove() throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw Failure.storage }
    }
    enum Failure: Error { case storage }
}
