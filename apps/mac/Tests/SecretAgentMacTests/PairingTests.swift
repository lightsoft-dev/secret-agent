import SwiftUI
import Vision
import XCTest
@testable import SecretAgentMac

@MainActor
final class PairingTests: XCTestCase {
    func testPopoverWidensOnlyWhileShowingPairingCode() async {
        let model = Model()
        model.enrollment = .notEnrolled
        let host = NSHostingView(rootView: MenuBarPopover(model: model))
        XCTAssertEqual(host.fittingSize.width, 380)
        model.pairState = .showing("sample", until: Date().addingTimeInterval(600))
        host.layoutSubtreeIfNeeded()
        XCTAssertEqual(host.fittingSize.width, 512)
        model.cancelPairing()
        host.layoutSubtreeIfNeeded()
        XCTAssertEqual(host.fittingSize.width, 380)
    }

    func testPairingCodeIsLargeAndReadableAtBothDisplayScales() async throws {
        // Approximate the length of a pairing payload without any pairing material.
        let sample = String(repeating: "Sample only. This cannot pair a computer. ", count: 9)
        let model = Model()
        model.enrollment = .notEnrolled
        model.pairState = .showing(sample, until: Date().addingTimeInterval(600))
        for scale: CGFloat in [1, 2] {
            let view = PopoverView(model: model)
                .environment(\.displayScale, scale)
            let renderer = ImageRenderer(content: view)
            renderer.scale = scale
            let image = try XCTUnwrap(renderer.cgImage)
            let request = VNDetectBarcodesRequest()
            request.symbologies = [.qr]
            try VNImageRequestHandler(cgImage: image).perform([request])
            let code = try XCTUnwrap(request.results?.first)
            XCTAssertEqual(code.payloadStringValue, sample)
            XCTAssertGreaterThanOrEqual(code.boundingBox.width * CGFloat(image.width) / scale, 360)
        }
    }
}
