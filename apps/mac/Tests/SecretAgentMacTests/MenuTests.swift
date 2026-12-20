import XCTest
@testable import SecretAgentMac

@MainActor
final class MenuTests: XCTestCase {
    func testPairingDeadlineClearsCodeAndRetryPreservesDestination() async throws {
        // Hold stdout open like "pair --code-only", without calling the daemon or a hub.
        let files = FileManager.default
        let dir = files.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try files.createDirectory(at: dir, withIntermediateDirectories: false)
        defer { try? files.removeItem(at: dir) }
        let helper = dir.appendingPathComponent("fixture")
        let stub = """
        #!/bin/sh
        echo "$4/$6"
        exec /bin/sleep 30
        """
        try stub.write(to: helper, atomically: true, encoding: .utf8)
        try files.setAttributes([.posixPermissions: 0o700], ofItemAtPath: helper.path)

        let model = Model()
        defer { model.cancelPairing() }
        model.pairingName = "Sample Mac"
        model.pairingHub = "https://hub.example.test"
        for _ in 0..<2 {
            model.showPairCode(binary: helper)
            for _ in 0..<100 where model.pairState == .starting {
                try await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTAssertEqual(model.pairCode, "https://hub.example.test/Sample Mac")
            let start = model.now
            XCTAssertEqual(clock(model.pairState.remaining(at: start)), "10:00")
            model.tick(start.addingTimeInterval(599.9))
            XCTAssertEqual(clock(model.pairState.remaining(at: model.now)), "00:01")
            model.tick(start.addingTimeInterval(600))
            XCTAssertEqual(model.pairState, .expired)
            XCTAssertTrue(model.pairCode.isEmpty)
        }
        model.cancelPairing()
        XCTAssertEqual(model.pairState, .idle)
    }

    func testOnlyUnexpiredUnspentLeasesAreActive() async {
        let model = Model()
        model.now = Date(timeIntervalSince1970: 150)
        model.leases = [
            Lease(id: "a", secret: "live", mode: "run", target: "example", session: "s",
                  issuedAt: 100, expiresAt: 200, uses: 2, maxUses: nil),
            Lease(id: "b", secret: "ended", mode: "run", target: "example", session: "s",
                  issuedAt: 100, expiresAt: 150, uses: 0, maxUses: nil),
            Lease(id: "c", secret: "used", mode: "run", target: "example", session: "s",
                  issuedAt: 100, expiresAt: 200, uses: 1, maxUses: 1),
        ]
        XCTAssertEqual(model.activeLeases.map(\.id), ["a"])
        XCTAssertEqual(model.activeLeases.first?.fractionLeft(at: model.now), 0.5)
        model.tick(Date(timeIntervalSince1970: 200))
        XCTAssertTrue(model.activeLeases.isEmpty)
    }
}
