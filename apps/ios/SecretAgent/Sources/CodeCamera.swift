import AVFoundation
import SwiftUI

/// A live camera view that reports each QR code it reads.
struct CodeCamera: UIViewRepresentable {
    let found: (String) -> Void
    let problem: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(found: found) }

    func makeUIView(context: Context) -> Preview {
        let view = Preview()
        view.layer.videoGravity = .resizeAspectFill
        let coordinator = context.coordinator
        AVCaptureDevice.requestAccess(for: .video) { allowed in
            guard allowed else {
                DispatchQueue.main.async { problem("Camera access was refused. Allow it in Settings, or paste the code.") }
                return
            }
            let session = AVCaptureSession()
            guard let device = AVCaptureDevice.default(for: .video), let input = try? AVCaptureDeviceInput(device: device), session.canAddInput(input) else {
                DispatchQueue.main.async { problem("No camera is available here. Paste the code instead.") }
                return
            }
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            guard session.canAddOutput(output) else { return }
            session.addOutput(output)
            output.setMetadataObjectsDelegate(coordinator, queue: .main)
            output.metadataObjectTypes = [.qr]
            coordinator.session = session
            DispatchQueue.main.async { view.layer.session = session }
            session.startRunning()
        }
        return view
    }

    func updateUIView(_ view: Preview, context: Context) {}

    static func dismantleUIView(_ view: Preview, coordinator: Coordinator) {
        let session = coordinator.session
        DispatchQueue.global().async { session?.stopRunning() }
    }

    final class Preview: UIView {
        override class var layerClass: AnyClass { AVCaptureVideoPreviewLayer.self }
        override var layer: AVCaptureVideoPreviewLayer { super.layer as! AVCaptureVideoPreviewLayer }
    }

    final class Coordinator: NSObject, AVCaptureMetadataOutputObjectsDelegate {
        let found: (String) -> Void
        var session: AVCaptureSession?
        private var last = ""
        init(found: @escaping (String) -> Void) { self.found = found }

        func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
            guard let text = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue, text != last else { return }
            last = text
            found(text)
        }
    }
}
