import XCTest
@testable import SecretAgentKit

final class ItemTests: XCTestCase {
    /// The cases core/src/otp.rs and pwa/test/items.mjs check as well.
    func testOneTimePasswords() throws {
        let data = try Data(contentsOf: InteropTests.root.appendingPathComponent("core/tests/data/otp.json"))
        let cases = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? JSON)
        for item in try XCTUnwrap(cases["good"] as? [JSON]) {
            let value = item["value"] as? String ?? "", otp = try Otp(Data(value.utf8))
            XCTAssertEqual(otp.account, item["account"] as? String, value)
            XCTAssertEqual([otp.digits, otp.period], [item["digits"] as? Int, item["period"] as? Int], value)
            XCTAssertEqual(otp.code(at: Date(timeIntervalSince1970: 59)), item["code_at_59"] as? String, value)
        }
        for bad in try XCTUnwrap(cases["bad"] as? [String]) { XCTAssertThrowsError(try Otp(Data(bad.utf8)), bad) }
        XCTAssertEqual(try Otp(Data("GEZDGNBVGY3TQOJQ".utf8)).secondsLeft(at: Date(timeIntervalSince1970: 59)), 1)
    }

    func testFields() throws {
        func login(_ fields: [String: String], _ value: String = "p\u{e4}ssword") throws -> [String: String] { try itemFields("login", fields, value: Data(value.utf8)) }
        XCTAssertEqual(try login(["username": " me+x@example.com ", "url": "https://example.com/login?next=token#x"]), ["username": "me+x@example.com", "url": "https://example.com/login"])
        XCTAssertEqual(try itemHint("login", Data("p\u{e4}ssword".utf8)), "8 characters")
        for bad in [[:], ["username": "-u"], ["username": "a b"], ["username": "me", "url": "https://me:pw@example.com"]] { XCTAssertThrowsError(try login(bad)) }
        XCTAssertThrowsError(try login(["username": "me"], "two\nlines"))
        let uri = Data("otpauth://totp/Shop:me@example.com?secret=GEZDGNBVGY3TQOJQ".utf8)
        XCTAssertEqual(try itemFields("totp", [:], value: uri), ["username": "me@example.com"])
        XCTAssertEqual(try itemHint("totp", uri), "6 digits, new every 30 s")
        XCTAssertEqual([try itemMode("login"), try itemMode("totp"), try itemMode("file")], ["run", "otp", "run"])
        XCTAssertEqual(itemFilename("-서비스 key (1).json"), "____ key _1_.json")
        XCTAssertNoThrow(try itemFields("file", ["filename": itemFilename("-서비스 key (1).json")], value: Data("x".utf8)))
    }
}
