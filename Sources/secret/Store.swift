import Foundation
import Security

struct Failure: Error, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
}

struct Store {
    private func query(_ name: String? = nil) -> [String: Any] {
        var q: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "local.secret.cli.v1",
        ]
        if let name { q[kSecAttrAccount as String] = name }
        return q
    }

    private func check(_ status: OSStatus) throws {
        if status != errSecSuccess {
            throw Failure(SecCopyErrorMessageString(status, nil) as String? ?? "Keychain error \(status)")
        }
    }

    func save(_ name: String, _ value: String, replace: Bool = true, description: String? = nil) throws {
        var data: [String:Any] = [kSecValueData as String: Data(value.utf8)]
        if let description { data[kSecAttrComment as String] = description }
        let status = SecItemAdd(query(name).merging(data) { _, v in v } as CFDictionary, nil)
        if replace && status == errSecDuplicateItem {
            try check(SecItemUpdate(query(name) as CFDictionary, data as CFDictionary))
        } else { try check(status) }
    }

    func read(_ name: String) throws -> String {
        var q = query(name)
        q[kSecReturnData as String] = true
        var item: CFTypeRef?
        try check(SecItemCopyMatching(q as CFDictionary, &item))
        guard let data = item as? Data, let value = String(data: data, encoding: .utf8),
              !value.contains("\0") else { throw Failure("Invalid stored text") }
        return value
    }

    func names() throws -> [String] {
        var q = query()
        q[kSecReturnAttributes as String] = true
        q[kSecMatchLimit as String] = kSecMatchLimitAll
        var items: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &items)
        if status == errSecItemNotFound { return [] }
        try check(status)
        guard let rows = items as? [[String: Any]] else { throw Failure("Invalid Keychain response") }
        return rows.compactMap { $0[kSecAttrAccount as String] as? String }.sorted()
    }

    func attributes(_ name: String) throws -> [String:Any] {
        var q = query(name)
        q[kSecReturnAttributes as String] = true
        var item: CFTypeRef?
        try check(SecItemCopyMatching(q as CFDictionary, &item))
        guard let attrs = item as? [String:Any] else { throw Failure("Missing attributes") }
        return attrs
    }

    func update(_ name: String, _ changes: [String:Any]) throws {
        try check(SecItemUpdate(query(name) as CFDictionary, changes as CFDictionary))
    }

    func delete(_ name: String) throws {
        try check(SecItemDelete(query(name) as CFDictionary))
    }
}
