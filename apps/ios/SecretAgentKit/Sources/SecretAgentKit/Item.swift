import Foundation

// Typed items: an SSH key or a file. The same rules as core/src/item.rs.

public let maxItemBytes = 64 * 1024

/// The one use a type allows, whatever a computer suggested.
func itemMode(_ type: String) throws -> String {
    switch type {
    case "ssh": return "ssh"
    case "file": return "run"
    default: throw KitError.message("This item type is not supported.")
    }
}

/// The public key inside an OpenSSH private key file, as "type base64".
public func sshPublicKey(_ value: Data) throws -> String {
    let bad = KitError.message("This is not an OpenSSH private key.")
    let begin = "-----BEGIN OPENSSH PRIVATE KEY-----", end = "-----END OPENSSH PRIVATE KEY-----"
    guard let text = String(data: value, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines),
          text.hasPrefix(begin), text.hasSuffix(end), text.count > begin.count + end.count,
          let decoded = Data(base64Encoded: String(text.dropFirst(begin.count).dropLast(end.count).filter { !$0.isWhitespace })) else { throw bad }
    let blob = [UInt8](decoded), magic = Array("openssh-key-v1\0".utf8)
    guard blob.starts(with: magic) else { throw bad }
    func take(_ bytes: [UInt8], _ at: inout Int) throws -> [UInt8] {
        let n = try number(bytes, &at)
        guard n <= bytes.count - at else { throw bad }
        defer { at += n }
        return Array(bytes[at..<at + n])
    }
    func number(_ bytes: [UInt8], _ at: inout Int) throws -> Int {
        guard bytes.count - at >= 4 else { throw bad }
        defer { at += 4 }
        return bytes[at..<at + 4].reduce(0) { $0 << 8 | Int($1) }
    }
    var at = magic.count
    guard try take(blob, &at) == Array("none".utf8) else { throw KitError.message("This SSH key has a passphrase. Remove it from a copy of the key first.") }
    _ = try take(blob, &at)
    _ = try take(blob, &at)
    guard try number(blob, &at) == 1 else { throw bad }
    let key = try take(blob, &at)
    var inner = 0
    let type = String(decoding: try take(key, &inner), as: UTF8.self)
    guard matches(type, "[A-Za-z0-9@.-]+") else { throw bad }
    return "\(type) \(Data(key).base64EncodedString())"
}

private func matches(_ s: String, _ pattern: String) -> Bool {
    s.range(of: "\\A(?:\(pattern))\\z", options: .regularExpression) != nil
}

/// Checks the visible fields. The public key always comes from the key itself.
func itemFields(_ type: String, _ given: [String: String], value: Data) throws -> [String: String] {
    _ = try itemMode(type)
    guard !value.isEmpty, value.count <= maxItemBytes else { throw KitError.message("An SSH key or a file can be up to 64 KiB, and not empty.") }
    func get(_ k: String) -> String { (given[k] ?? "").trimmingCharacters(in: .whitespaces) }
    if type == "file" {
        let filename = get("filename")
        guard matches(filename, "(?!-)[A-Za-z0-9._ -]{1,128}"), filename != ".", filename != ".." else {
            throw KitError.message("A file name is letters, digits, spaces, dots, dashes and underscores.")
        }
        return ["filename": filename]
    }
    var fields = ["public_key": try sshPublicKey(value)]
    let host = get("host"), port = get("port"), username = get("username")
    guard host.isEmpty || matches(host, "(?!-)[A-Za-z0-9.:\\[\\]-]{1,253}") else { throw KitError.message("The host is a name or an address only.") }
    guard port.isEmpty || (matches(port, "[0-9]+") && (1...65535).contains(Int(port) ?? 0)) else { throw KitError.message("A port is a number from 1 to 65535.") }
    guard username.isEmpty || matches(username, "(?!-)[A-Za-z0-9._-]{1,64}") else { throw KitError.message("A user name is letters, digits, dots, dashes and underscores.") }
    for (k, v) in [("host", host), ("port", port), ("username", username)] where !v.isEmpty { fields[k] = v }
    return fields
}

/// What to compare before storing an item: an SSH key's fingerprint as
/// `ssh-keygen -l` prints it, or a file's size and the start of its SHA-256.
public func itemHint(_ type: String, _ value: Data) throws -> String {
    if type == "ssh" {
        let parts = try sshPublicKey(value).split(separator: " ").map(String.init)
        let digest = sha256(Data(base64Encoded: parts[1]) ?? Data()).base64EncodedString()
        return "\(parts[0]) SHA256:\(digest.replacingOccurrences(of: "=", with: ""))"
    }
    return "\(value.count) bytes, SHA-256 \(sha256(value).prefix(8).map { String(format: "%02x", $0) }.joined())"
}

/// An item in a few words: "SSH key · git@example.com:22". Nil for a plain value.
public func itemLabel(_ meta: JSON?) -> String? {
    let f = meta?["fields"] as? [String: String] ?? [:]
    switch meta?["type"] as? String {
    case "ssh":
        let port = f["host"] != nil && f["port"] != nil ? ":\(f["port"]!)" : ""
        let place = [f["username"], f["host"]].compactMap { $0 }.joined(separator: "@") + port
        return "SSH key" + (place.isEmpty ? "" : " · \(place)")
    case "file": return "File · \(f["filename"] ?? "")"
    default: return nil
    }
}

/// The part of a typed item that is signed with its lease.
func leaseItem(_ meta: JSON?) -> JSON? {
    guard let type = meta?["type"] as? String else { return nil }
    return ["type": type, "fields": meta?["fields"] as? JSON ?? [:]]
}
