// Runs the kit against the real hub and daemon (build them first: `cargo build`).
import XCTest
@testable import SecretAgentKit

final class InteropTests: XCTestCase {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    static let bin = root.appendingPathComponent("target/debug")
    let dir = "/tmp/sak\(getpid())"
    let hubURL = "http://127.0.0.1:18851", echo = "127.0.0.1:18852"
    var procs: [Process] = []

    func spawn(_ path: String, _ args: [String], env: [String: String] = [:]) -> Process {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        p.environment = ProcessInfo.processInfo.environment.merging(env) { $1 }
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        try! p.run()
        procs.append(p)
        return p
    }

    func agent(_ args: [String], input: String = "") async -> (Int32, String) {
        await withCheckedContinuation { done in
            DispatchQueue.global().async {
                let p = Process(), out = Pipe(), inp = Pipe()
                p.executableURL = Self.bin.appendingPathComponent("secret-agent")
                p.arguments = args
                p.environment = ProcessInfo.processInfo.environment.merging(["SECRET_AGENT_HOME": self.dir + "/c", "SECRET_AGENT_SESSION": "test:\(getpid())"]) { $1 }
                p.standardOutput = out; p.standardError = FileHandle.nullDevice; p.standardInput = inp
                try! p.run()
                inp.fileHandleForWriting.write(Data(input.utf8)); try? inp.fileHandleForWriting.close()
                let text = String(decoding: out.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self)
                p.waitUntilExit()
                done.resume(returning: (p.terminationStatus, text))
            }
        }
    }

    override func setUp() async throws {
        try FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        _ = spawn(Self.bin.appendingPathComponent("secret-agent-hub").path, ["--listen", "127.0.0.1:18851", "--db", dir + "/hub.db"])
        _ = spawn("/usr/bin/python3", ["-c", """
        import http.server, json
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"path": self.path, "auth": self.headers.get("Authorization")}).encode())
            def log_message(self, *a): pass
        http.server.HTTPServer(("127.0.0.1", 18852), H).serve_forever()
        """])
        try await Task.sleep(nanoseconds: 1_200_000_000)
    }

    override func tearDown() async throws {
        _ = await agent(["revoke"])
        // Stop only this test's daemon: it is the one whose socket lives under our directory.
        let find = Process(), out = Pipe()
        find.executableURL = URL(fileURLWithPath: "/bin/sh")
        find.arguments = ["-c", "for p in $(pgrep -f 'target/debug/secret-agent daemon'); do ps eww -p $p | grep -q 'SECRET_AGENT_HOME=\(dir)/c' && kill $p; done"]
        find.standardOutput = out; try? find.run(); find.waitUntilExit()
        procs.forEach { $0.terminate() }
        try? FileManager.default.removeItem(atPath: dir)
    }

    func answer(_ phone: Phone, _ choice: Choice) async throws -> Int? {
        for _ in 0..<60 {
            if let request = (try await phone.remote()["requests"] as? [JSON])?.first { return try await phone.decide(request, choice) }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        XCTFail("no request arrived"); return nil
    }

    func rpc(_ request: JSON) async throws -> JSON {
        let (_, out) = await agent(["rpc"], input: canonicalJson(request))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: Data(out.utf8)) as? JSON)
    }

    func waiting() async throws -> MacRequest {
        for _ in 0..<60 {
            if let row = (try await rpc(["op": "status"])["waiting"] as? [JSON])?.first,
               let request = MacRequest(row) { return request }
            try await Task.sleep(nanoseconds: 100_000_000)
        }
        throw KitError.message("No request arrived")
    }

    func testDelegatedMac() async throws {
        // Software keys are test doubles only. Production Mac keys require the Secure Enclave.
        let (phone, _) = try await Phone.create(hub: hubURL, name: "Test phone", signKey: SoftwareSignKey(), encKey: SoftwareEncKey(), save: { _ in })
        let (joined, _) = await agent(["join", phone.invite(), "--name", "Mac"])
        XCTAssertEqual(joined, 0)
        let devices = try await phone.remote()["devices"] as? [JSON] ?? []
        let computer = try XCTUnwrap(devices.first { $0["status"] as? String == "pending" })
        let id = try XCTUnwrap(computer["id"] as? String)
        try await phone.approveDevice(computer)
        try await phone.addSecret(name: "test.local", policy: Policy(hosts: [echo], maxSecs: 30), value: randomBytes(20).base64EncodedData())
        let inventory = try await rpc(["op": "ls"])
        let entry = try XCTUnwrap((inventory["secrets"] as? [JSON])?.first)
        XCTAssertEqual(Set(entry.keys), ["name", "hosts", "modes", "max_lease_secs"])
        XCTAssertEqual(entry["name"] as? String, "test.local")
        let sign = SoftwareSignKey(), enc = SoftwareEncKey()
        let code = MacApprovalCode(computer: id, signing: b64u(sign.publicRaw), encryption: b64u(enc.publicRaw))
        XCTAssertThrowsError(try phone.readMacCode("sa2.bad"))
        let pairedSigning = try XCTUnwrap(computer["sign_pub"] as? String)
        XCTAssertThrowsError(try phone.readMacCode(MacApprovalCode(computer: id, signing: code.signing, encryption: pairedSigning).text))
        XCTAssertThrowsError(try phone.readMacCode(MacApprovalCode(computer: id, signing: code.signing + "=", encryption: code.encryption).text))
        XCTAssertThrowsError(try phone.readMacCode(MacApprovalCode(computer: randomId(), signing: code.signing, encryption: code.encryption).text))
        let before = try await rpc(["op": "status"])
        XCTAssertNil(before["mac_signer"] as? String)
        try await phone.enableMacApproval(phone.readMacCode(code.text))
        let after = try await rpc(["op": "status"])
        XCTAssertTrue(after["mac_signer"] as? String == code.signing)
        let args = ["http", "--secret", "test.local", "--reason", "testing", "--minutes", "5", "http://\(echo)/ok"]

        async let first = agent(args)
        let request = try await waiting()
        let wrong = try await rpc(["op": "mac-key", "id": request.id, "mac_nonce": randomId()])
        XCTAssertEqual(wrong["ok"] as? Bool, false)
        let packet = try await rpc(["op": "mac-key", "id": request.id, "mac_nonce": request.nonce])
        XCTAssertEqual(packet["ok"] as? Bool, true)
        var changed = packet
        var grant = try XCTUnwrap(packet["grant"] as? JSON)
        grant["recipient"] = b64u(SoftwareEncKey().publicRaw)
        changed["grant"] = grant
        XCTAssertThrowsError(try request.delivery(computer: id, packet: changed, signing: sign, encryption: enc))
        XCTAssertThrowsError(try request.delivery(computer: id, packet: packet, signing: sign, encryption: SoftwareEncKey()))
        var secret = try XCTUnwrap(packet["secret"] as? JSON)
        secret["meta"] = try Phone.meta(name: request.secret, policy: Policy(hosts: ["elsewhere"]))
        changed = packet
        changed["secret"] = secret
        XCTAssertThrowsError(try request.delivery(computer: id, packet: changed, signing: sign, encryption: enc))
        do {
            try await request.decide(hub: hubURL, computer: id, packet: nil, signing: SoftwareSignKey(), encryption: enc)
            XCTFail("Wrong signer was accepted")
        } catch KitError.hub(401, _) {}
        try await request.decide(hub: hubURL, computer: id, packet: packet, signing: sign, encryption: enc)
        let (success, body) = await first
        XCTAssertEqual(success, 0)
        XCTAssertTrue(body.contains("Bearer [redacted]"))
        do {
            try await request.decide(hub: hubURL, computer: id, packet: packet, signing: sign, encryption: enc)
            XCTFail("The same request was approved twice")
        } catch KitError.hub(409, _) {}

        // Even when the CLI asked for minutes, a second call requires another approval.
        async let second = agent(args)
        let secondRequest = try await waiting()
        XCTAssertNotEqual(request.nonce, secondRequest.nonce)
        try await secondRequest.decide(hub: hubURL, computer: id, packet: nil, signing: sign, encryption: enc)
        let (denied, _) = await second
        XCTAssertEqual(denied, 77)
        async let third = agent(args)
        let last = try await waiting()
        try await phone.disableMacApproval(id)
        let revoked = try await rpc(["op": "mac-key", "id": last.id, "mac_nonce": last.nonce])
        XCTAssertEqual(revoked["ok"] as? Bool, false)
        do {
            try await last.decide(hub: hubURL, computer: id, packet: packet, signing: sign, encryption: enc)
            XCTFail("Revoked signer was accepted")
        } catch KitError.hub(let status, _) { XCTAssertTrue([401, 403].contains(status)) }
        _ = try await answer(phone, .once)
        let (viaPhone, _) = await third
        XCTAssertEqual(viaPhone, 0)
    }

    func testRequestsOfOneCommand() {
        func request(_ id: String, _ key: String, _ batch: String?, _ more: JSON = [:]) -> JSON {
            var r: JSON = ["id": id, "secret_id": key, "computer": "mac", "session": "s", "target": "make", "reason": "why", "once": true, "secs": 0]
            r["batch"] = batch
            return r.merging(more) { $1 }
        }
        let rows = { (list: [JSON]) in Phone.together(list).map { $0.map { $0["id"] as? String ?? "" } } }
        XCTAssertEqual(rows([request("1", "a", "x"), request("2", "b", nil), request("3", "c", "x"), request("4", "d", nil)]), [["1", "3"], ["2"], ["4"]])
        // Another command, computer or key count under the same mark is shown by itself.
        XCTAssertEqual(rows([request("1", "a", "x"), request("2", "b", "x", ["target": "rm"]), request("3", "c", "x", ["computer": "other"]),
                             request("4", "d", "x", ["once": false, "secs": 900]), request("5", "a", "x")]), [["1"], ["2"], ["3"], ["4"], ["5"]])
    }

    func testGroups() throws {
        // A state saved before groups existed still loads.
        let old = Data(#"{"hub":"h","name":"n","vaultLabel":"l","hubVaultId":"v","deviceId":"d","computers":{}}"#.utf8)
        var saved: PhoneState?
        let phone = Phone(state: try JSONDecoder().decode(PhoneState.self, from: old), signKey: SoftwareSignKey(), encKey: SoftwareEncKey(), save: { saved = $0 })
        XCTAssertEqual(phone.groups, [])
        var work = KeyGroup(name: "Work", keys: ["a", "b"], computers: ["pc"])
        let home = KeyGroup(name: "Home", keys: ["b", "c"])
        phone.save(group: work)
        phone.save(group: home)
        XCTAssertEqual(phone.groups.map(\.keys), [["a"], ["b", "c"]], "a key is in one group")
        phone.setGroup(work.id, of: "c")
        phone.setGroup(nil, of: "b")
        XCTAssertEqual(phone.groups.map(\.keys), [["a", "c"], []])
        work.name = "Deploys"; work.keys = ["c"]
        phone.save(group: work)
        phone.deleteGroup(home.id)
        XCTAssertEqual(saved?.groups, [work])
    }

    func testAgainstTheRealHubAndDaemon() async throws {
        XCTAssertEqual(recoveryText(Data(count: 32)), Array(repeating: "AAAA", count: 13).joined(separator: "-"))

        let (phone, recovery) = try await Phone.create(hub: hubURL, name: "Test iPhone", signKey: SoftwareSignKey(), encKey: SoftwareEncKey(), save: { _ in })
        XCTAssertNotNil(recovery.range(of: "^([A-Z2-7]{4}-){12}[A-Z2-7]{4}$", options: .regularExpression))

        // A computer joins; fingerprints match; approve.
        let (code, out) = await agent(["join", phone.invite(), "--name", "atlas"])
        XCTAssertEqual(code, 0)
        let devices = try await phone.remote()["devices"] as? [JSON] ?? []
        let pending = try XCTUnwrap(devices.first { $0["status"] as? String == "pending" })
        XCTAssertTrue(out.contains(fingerprint(signPub: pending["sign_pub"] as! String, encPub: pending["enc_pub"] as! String)))
        try await phone.approveDevice(pending)

        // A secret stored on the phone; a 5-minute lease the Rust daemon opens and uses.
        try await phone.addSecret(name: "test.api", policy: Policy(hosts: [echo], allowRun: true, maxSecs: 600), value: Data("sk_live_FROM_IPHONE_1234".utf8))
        async let call = agent(["http", "--secret", "test.api", "--reason", "check", "--minutes", "5", "http://\(echo)/v1/a"])
        let expires = try await answer(phone, .seconds(300))
        let (c1, body) = await call
        XCTAssertEqual(c1, 0)
        XCTAssertTrue(body.contains("\"auth\": \"Bearer [redacted]\""), body)
        XCTAssertNotNil(expires)
        let (_, again) = await agent(["http", "--secret", "test.api", "--reason", "again", "http://\(echo)/v1/b"])
        XCTAssertTrue(again.contains("/v1/b"))

        // The phone sees the lease and its uses; revoking ends it on the computer.
        try await Task.sleep(nanoseconds: 400_000_000)
        let live = liveLeases(try await phone.events(after: 0))
        XCTAssertEqual(live.count, 1)
        XCTAssertEqual(live.first?.uses, 2)
        try await phone.revoke(["all": true])
        try await Task.sleep(nanoseconds: 1_200_000_000)
        let (_, status) = await agent(["status"])
        XCTAssertTrue(status.contains("none"), status)

        // Opened ahead under one unlock: no request, any session, until it is turned off.
        let atlas = try XCTUnwrap(pending["id"] as? String)
        let once = CountingEncKey(phone.encKey)
        let counted = Phone(state: phone.state, signKey: phone.signKey, encKey: once, save: { _ in })
        try await counted.openAhead(["test.api"], on: [atlas], secs: 99_999)
        XCTAssertEqual(once.uses, 1)
        let (c4, open) = await agent(["http", "--secret", "test.api", "--reason", "ahead", "http://\(echo)/v1/ahead"])
        XCTAssertEqual(c4, 0)
        XCTAssertTrue(open.contains("/v1/ahead"), open)
        let (c5, value) = await agent(["run", "--need", "test.api", "--reason", "ahead", "--", "sh", "-c", "echo ${#TEST_API}"])
        XCTAssertEqual(c5, 0)
        XCTAssertEqual(value.trimmingCharacters(in: .whitespacesAndNewlines), "24")
        var rows = grouped(liveLeases(try await phone.events(after: 0)))
        XCTAssertEqual(rows.count, 1, "both uses of the key are one row")
        XCTAssertEqual(rows.first?.ids.count, 2)
        XCTAssertEqual(rows.first?.uses, 2)
        XCTAssertEqual(rows.first.map { $0.expiresAt - $0.issuedAt == maxAheadSecs }, true, "the chosen time, up to eight hours")
        // Turned on again it replaces the first, and then it is turned off.
        try await phone.openAhead(["test.api"], on: [atlas], secs: 60, replacing: rows)
        rows = grouped(liveLeases(try await phone.events(after: 0)))
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows.first.map { $0.expiresAt - $0.issuedAt <= 61 }, true)
        try await phone.end(rows[0])
        try await Task.sleep(nanoseconds: 1_200_000_000)
        let (_, off) = await agent(["status"])
        XCTAssertTrue(off.contains("none"), off)
        do { try await phone.openAhead(["missing"], on: [atlas], secs: 60); XCTFail("opened a key that does not exist") } catch {}

        // Deny; then a command with the value masked.
        async let denied = agent(["http", "--secret", "test.api", "--reason", "no", "http://\(echo)/v1/d"])
        _ = try await answer(phone, .deny)
        let (c2, _) = await denied
        XCTAssertEqual(c2, 77)
        async let ran = agent(["run", "--need", "test.api", "--reason", "print", "--", "sh", "-c", "echo v=$TEST_API"])
        _ = try await answer(phone, .once)
        let (_, printed) = await ran
        XCTAssertEqual(printed.trimmingCharacters(in: .whitespacesAndNewlines), "v=[redacted]")

        // A key typed on the computer, confirmed here.
        let (c3, _) = await agent(["add", "github.token", "--hosts", echo, "--header", "Authorization: token {}"], input: "ghp_FROM_COMPUTER_wxyz")
        XCTAssertEqual(c3, 0)
        let deposits = try await phone.remote()["deposits"] as? [JSON] ?? []
        let deposit = try XCTUnwrap(deposits.first)
        XCTAssertEqual(valueHint(try phone.openDeposit(deposit)), "22 characters, ends in wxyz")
        try await phone.storeDeposit(deposit, policy: Policy(hosts: [echo], header: "Authorization: token {}", maxSecs: 900))
        async let gh = agent(["http", "--secret", "github.token", "--reason", "gh", "http://\(echo)/gh"])
        _ = try await answer(phone, .once)
        let (_, ghBody) = await gh
        XCTAssertTrue(ghBody.contains("token [redacted]"), ghBody)

        // An SSH key and a file from the computer. The type decides the use, and the
        // daemon takes the fields from the lease this phone signed.
        let data = Self.root.appendingPathComponent("core/tests/data")
        let key = try String(contentsOf: data.appendingPathComponent("ed25519"), encoding: .utf8)
        let shownKey = try String(contentsOf: data.appendingPathComponent("ed25519.fingerprint"), encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        XCTAssertThrowsError(try sshPublicKey(Data(contentsOf: data.appendingPathComponent("ed25519_passphrase"))))
        for (args, input, type) in [(["deploy.key", "--type", "ssh", "--host", "example.com", "--username", "git"], key, "ssh"), (["gcp.sa", "--type", "file", "--filename", "sa.json"], "{\"a\": 1}\n", "file")] {
            let (code, printed) = await agent(["add"] + args, input: input)
            XCTAssertEqual(code, 0)
            let waiting = try await phone.remote()["deposits"] as? [JSON]
            let sent = try XCTUnwrap(waiting?.first)
            let hint = try itemHint(type, phone.openDeposit(sent))
            XCTAssertTrue(printed.contains(hint), printed)
            if type == "ssh" { XCTAssertEqual(hint, shownKey) }
            let fields = try XCTUnwrap((sent["suggested"] as? JSON)?["fields"] as? [String: String])
            try await phone.storeDeposit(sent, policy: Policy(type: type, fields: fields, maxSecs: 600))
        }
        async let signing = agent(["run", "--need", "deploy.key", "--reason", "list", "--", "sh", "-c", "ssh-add -l; echo $DEPLOY_KEY_USERNAME@$DEPLOY_KEY_HOST"])
        _ = try await answer(phone, .once)
        let (_, listed) = await signing
        XCTAssertTrue(listed.contains(shownKey.split(separator: " ")[1]) && listed.contains("git@example.com"), listed)
        async let reading = agent(["run", "--need", "gcp.sa", "--reason", "read", "--", "sh", "-c", "wc -c < $GCP_SA_FILE"])
        _ = try await answer(phone, .once)
        let (_, size) = await reading
        XCTAssertEqual(size.trimmingCharacters(in: .whitespacesAndNewlines), "9")
        // A login and a one-time password saved on this phone.
        try await phone.addSecret(name: "shop.login", policy: Policy(type: "login", fields: ["username": "me", "url": "https://shop.example"], maxSecs: 600), value: Data("p@ss word".utf8))
        try await phone.addSecret(name: "shop.otp", policy: Policy(type: "totp", fields: [:], maxSecs: 600), value: Data("GEZD GNBV GY3T QOJQ".utf8))
        async let signIn = agent(["run", "--need", "shop.login,shop.otp", "--reason", "sign in", "--", "sh", "-c", "echo $SHOP_LOGIN_USERNAME $SHOP_LOGIN_URL ${#SHOP_LOGIN_PASSWORD} ${#SHOP_OTP_CODE} $SHOP_OTP_CODE"])
        _ = try await answer(phone, .once)
        _ = try await answer(phone, .once)
        let (_, signedIn) = await signIn
        XCTAssertEqual(signedIn.trimmingCharacters(in: .whitespacesAndNewlines), "me https://shop.example 9 6 [redacted]")

        // A key sent and used right away: stored and allowed together, under one unlock.
        let (sentFresh, _) = await agent(["add", "fresh.sa", "--type", "file", "--filename", "sa.json"], input: "{\"b\": 2}\n")
        XCTAssertEqual(sentFresh, 0)
        async let firstUse = agent(["run", "--need", "fresh.sa", "--reason", "now", "--", "sh", "-c", "wc -c < $FRESH_SA_FILE"])
        var both: (JSON, JSON)?
        for _ in 0..<80 where both == nil {
            let state = try await phone.remote()
            if let d = (state["deposits"] as? [JSON])?.first, let use = Phone.pendingUse(of: d, in: state["requests"] as? [JSON] ?? []) { both = (d, use) }
            else { try await Task.sleep(nanoseconds: 75_000_000) }
        }
        let (fresh, use) = try XCTUnwrap(both)
        let unlocked = CountingEncKey(phone.encKey)
        _ = try phone.openDeposit(fresh, using: unlocked)
        try await phone.storeDeposit(fresh, policy: Policy(type: "file", fields: ["filename": "sa.json"], maxSecs: 600), granting: (use, .once), using: unlocked)
        XCTAssertEqual(unlocked.uses, 3, "every step uses the key that was unlocked once")
        let (_, freshSize) = await firstUse
        XCTAssertEqual(freshSize.trimmingCharacters(in: .whitespacesAndNewlines), "9")
        XCTAssertThrowsError(try Phone.meta(name: "x", policy: Policy(type: "ssh", fields: ["host": "-oProxyCommand=x"]), value: Data(key.utf8)))
        XCTAssertThrowsError(try Phone.meta(name: "x", policy: Policy(type: "file", fields: ["filename": "../x"]), value: Data("x".utf8)))

        // A new phone takes over with the recovery code.
        // This hub asks for no account.
        // A second computer shows a code; the phone reads it and pairs, with no fingerprint to compare.
        let shown = Process(), shownOut = Pipe()
        shown.executableURL = Self.bin.appendingPathComponent("secret-agent")
        shown.arguments = ["pair", "--hub", hubURL, "--name", "borealis", "--code-only"]
        shown.environment = ProcessInfo.processInfo.environment.merging(["SECRET_AGENT_HOME": dir + "/s"]) { $1 }
        shown.standardOutput = shownOut; shown.standardError = FileHandle.nullDevice
        try shown.run()
        let codeLine = String(decoding: shownOut.fileHandleForReading.availableData, as: UTF8.self).split(separator: "\n").first.map(String.init) ?? ""
        let scan = try phone.readPairCode(codeLine)
        XCTAssertEqual(scan.name, "borealis")
        XCTAssertThrowsError(try phone.readPairCode("sa1.nope"))
        try await phone.pairScanned(scan)
        // Polled rather than waitUntilExit(): that can miss the exit inside an async test and wait forever.
        while shown.isRunning { try await Task.sleep(nanoseconds: 100_000_000) }
        XCTAssertEqual(shown.terminationStatus, 0)
        XCTAssertTrue(String(decoding: shownOut.fileHandleForReading.readDataToEndOfFile(), as: UTF8.self).contains("borealis is paired with Test iPhone"))

        let required = await Phone.accountRequired(hub: hubURL)
        XCTAssertFalse(required)

        let phone2 = try await Phone.restore(hub: hubURL, name: "New iPhone", recovery: recovery, signKey: SoftwareSignKey(), encKey: SoftwareEncKey(), save: { _ in })
        let remote = try await phone2.remote()
        XCTAssertEqual(Set((remote["secrets"] as? [JSON] ?? []).compactMap { $0["id"] as? String }), ["deploy.key", "fresh.sa", "gcp.sa", "github.token", "test.api", "shop.login", "shop.otp"])
        XCTAssertEqual(try phone2.vaultKey(remote).count, 32)

        // The vault is deleted: the hub no longer answers this phone, and the recovery code opens nothing.
        try await phone2.deleteVault()
        do { _ = try await phone2.remote(); XCTFail("the hub still answers for a deleted vault") } catch {}
        do {
            _ = try await Phone.restore(hub: hubURL, name: "Third iPhone", recovery: recovery, signKey: SoftwareSignKey(), encKey: SoftwareEncKey(), save: { _ in })
            XCTFail("the recovery code still opens a deleted vault")
        } catch {}
    }
}

/// Counts how often a key is used.
private final class CountingEncKey: EncKey {
    private let key: EncKey
    private(set) var uses = 0
    init(_ key: EncKey) { self.key = key }
    var publicRaw: Data { key.publicRaw }
    func dh(_ peer: Data) throws -> Data { uses += 1; return try key.dh(peer) }
}
