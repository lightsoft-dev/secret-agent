import CryptoKit
import Foundation

/// A one-time password (RFC 6238), read from what a site hands out for two-step sign-in: the
/// otpauth:// address behind its QR code, or the setup key alone. The same rules as core/src/otp.rs.
public struct Otp: Sendable {
    private enum Algorithm { case sha1, sha256, sha512 }
    private var key = Data()
    private var algorithm = Algorithm.sha1
    public private(set) var digits = 6
    /// Seconds each code lasts.
    public private(set) var period = 30
    /// The account named in the address, or empty.
    public private(set) var account = ""

    public init(_ value: Data) throws {
        let bad = KitError.message("Enter the setup key, or scan the QR code. A 6-digit code is not enough.")
        guard let text = String(data: value, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) else { throw bad }
        guard text.contains(":") else {
            guard let key = Self.base32(text) else { throw bad }
            self.key = key
            return
        }
        let start = "otpauth://totp/"
        guard text.lowercased().hasPrefix(start), let mark = text.firstIndex(of: "?"),
              let from = text.index(text.startIndex, offsetBy: start.count, limitedBy: mark),
              let label = String(text[from..<mark]).removingPercentEncoding else { throw bad }
        // "Issuer:account", or the account alone.
        account = (label.firstIndex(of: ":").map { String(label[label.index(after: $0)...]) } ?? label).trimmingCharacters(in: .whitespacesAndNewlines)
        for pair in text[text.index(after: mark)...].split(separator: "&") {
            let parts = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false)
            guard let value = (parts.count > 1 ? String(parts[1]) : "").removingPercentEncoding else { throw bad }
            switch parts[0] {
            case "secret":
                guard let key = Self.base32(value) else { throw bad }
                self.key = key
            case "algorithm":
                switch value.uppercased() {
                case "SHA1": algorithm = .sha1
                case "SHA256": algorithm = .sha256
                case "SHA512": algorithm = .sha512
                default: throw bad
                }
            case "digits":
                guard ["6", "7", "8"].contains(value), let n = Int(value) else { throw bad }
                digits = n
            case "period":
                guard value.count <= 3, value.utf8.allSatisfy({ (48...57).contains($0) }), let n = Int(value), (10...300).contains(n) else { throw bad }
                period = n
            default: break
            }
        }
        guard !key.isEmpty else { throw bad }
    }

    /// A setup key as sites print it: base32 in any case, often in groups.
    private static func base32(_ text: String) -> Data? {
        var acc: UInt32 = 0, bits: UInt32 = 0, out = Data()
        var body = Substring(text)
        while body.hasSuffix("=") { body.removeLast() }
        for byte in body.utf8 where byte != 32 && byte != 45 {
            let v: UInt8
            switch byte {
            case 65...90: v = byte - 65
            case 97...122: v = byte - 97
            case 50...55: v = byte - 24
            default: return nil
            }
            acc = acc << 5 | UInt32(v)
            bits += 5
            if bits >= 8 {
                bits -= 8
                out.append(UInt8(truncatingIfNeeded: acc >> bits))
                acc &= (1 << bits) - 1
            }
        }
        // Shorter than any real key: most likely a code, not the key that makes codes.
        return (8...128).contains(out.count) ? out : nil
    }

    public func code(at time: Date) -> String {
        let step = withUnsafeBytes(of: (UInt64(max(0, time.timeIntervalSince1970)) / UInt64(period)).bigEndian) { Data($0) }
        let key = SymmetricKey(data: key)
        let digest: [UInt8]
        switch algorithm {
        case .sha1: digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: step, using: key))
        case .sha256: digest = Array(HMAC<SHA256>.authenticationCode(for: step, using: key))
        case .sha512: digest = Array(HMAC<SHA512>.authenticationCode(for: step, using: key))
        }
        let at = Int(digest[digest.count - 1] & 15)
        let number = digest[at..<at + 4].reduce(UInt32(0)) { $0 << 8 | UInt32($1) } & 0x7fff_ffff
        let text = String(number % [1_000_000, 10_000_000, 100_000_000][digits - 6])
        return String(repeating: "0", count: digits - text.count) + text
    }

    public func secondsLeft(at time: Date) -> Int { period - Int(time.timeIntervalSince1970) % period }
}
