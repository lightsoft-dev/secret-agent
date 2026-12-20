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
        XCTAssertEqual(vault.keys.map(\.id), ["build.token", "reports.staging"])
        vault.tick(Date().addingTimeInterval(121))
        XCTAssertTrue(vault.keys.isEmpty)
        XCTAssertFalse(vault.unlocked)
        vault.unlock()
        try await settled(vault)
        vault.sync(["ok": false])
        XCTAssertTrue(vault.keys.isEmpty)
        XCTAssertFalse(vault.unlocked)
    }
}
