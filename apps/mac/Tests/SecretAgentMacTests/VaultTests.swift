import XCTest
@testable import SecretAgentMac

@MainActor
final class VaultTests: XCTestCase {
    let paired: [String: Any] = ["ok": true, "enrollment": "active", "device_id": "fixture", "hub": "https://hub.example"]
    let rows: [[String: Any]] = [
        ["name": "reports.staging", "modes": ["http"], "hosts": ["reports.example.com"], "max_lease_secs": 900],
        ["name": "build.token", "modes": ["http", "run"], "hosts": [], "max_lease_secs": 120],
    ]

    private func settled(_ vault: MacVault) async throws {
        for _ in 0..<100 where vault.busy { try await Task.sleep(nanoseconds: 10_000_000) }
        XCTAssertFalse(vault.busy)
    }

    func testNoInventoryWithoutAuthentication() async throws {
        let vault = MacVault(authenticate: { _, _ in false }, inventory: {
            XCTFail("Cancelled authentication must not fetch the inventory")
            return [:]
        })
        vault.sync(paired)
        vault.unlock()
        try await settled(vault)
        XCTAssertFalse(vault.unlocked)
        XCTAssertTrue(vault.keys.isEmpty)
    }

    func testLockDiscardsLateResults() async throws {
        let vault = MacVault(authenticate: { _, _ in true }, inventory: { [rows] in
            try? await Task.sleep(nanoseconds: 50_000_000)
            return ["ok": true, "secrets": rows]
        })
        vault.sync(paired)
        vault.unlock()
        await Task.yield()
        vault.lock()
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertTrue(vault.keys.isEmpty)
        XCTAssertFalse(vault.unlocked)
    }

    func testInventoryRelocksAndPairingIsNotApproval() async throws {
        let vault = MacVault(authenticate: { _, _ in true }, inventory: { [rows] in ["ok": true, "secrets": rows] })
        vault.sync(paired)
        vault.unlock()
        try await settled(vault)
        XCTAssertTrue(vault.unlocked)
        XCTAssertFalse(vault.enabled)
        XCTAssertEqual(vault.remaining(at: Date().addingTimeInterval(-1)), 120)
        XCTAssertEqual(vault.keys.map(\.id), ["build.token", "reports.staging"])
        XCTAssertEqual(vault.keys.filter { $0.matches("  BUILD  ") }.map(\.id), ["build.token"])
        XCTAssertEqual(vault.keys.filter { $0.matches("Example.COM") }.map(\.id), ["reports.staging"])
        XCTAssertFalse(vault.keys.contains { $0.matches("unknown") })
        vault.tick(Date().addingTimeInterval(121))
        XCTAssertEqual(vault.remaining(at: Date()), 0)
        XCTAssertTrue(vault.keys.isEmpty)
        XCTAssertFalse(vault.unlocked)
        vault.unlock()
        try await settled(vault)
        vault.sync(["ok": false])
        XCTAssertTrue(vault.keys.isEmpty)
        XCTAssertFalse(vault.unlocked)
    }

    func testPendingRequestAloneCannotEnableMacApproval() async throws {
        let vault = MacVault()
        let item = Waiting(id: String(repeating: "a", count: 24), secret: "reports.staging", mode: "http",
                           target: "reports.example.com", session: "sample", asksFor: "One use")
        var row: [String: Any] = ["id": item.id, "secret": item.secret, "mode": item.mode,
                                  "target": item.target, "session": item.session, "reason": "Sample reason"]
        var status = paired
        status["waiting"] = [row]
        vault.sync(status)
        XCTAssertTrue(vault.requests.isEmpty)
        row["mac_nonce"] = String(repeating: "b", count: 24)
        status["waiting"] = [row]
        vault.sync(status)
        let request = try XCTUnwrap(vault.requests.first)
        XCTAssertEqual(request.target, item.target)
        XCTAssertEqual(request.reason, "Sample reason")
        XCTAssertNil(vault.localRequest(for: item))
        vault.sync(paired)
        XCTAssertTrue(vault.requests.isEmpty)
    }
}
