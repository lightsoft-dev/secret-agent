import SwiftUI
import UIKit

/// A hidden text field for a value that goes only to the vault.
///
/// When a screen with a filled `SecureField` closes, iOS offers to copy the value into Apple's
/// Passwords app, whatever its content type says. This field is empty and not secure by then.
struct SecretField: UIViewRepresentable {
    @Binding var text: String

    func makeUIView(context: Context) -> UITextField {
        let field = SelfClearingField()
        field.isSecureTextEntry = true
        field.textContentType = .oneTimeCode
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.spellCheckingType = .no
        field.font = .preferredFont(forTextStyle: .body)
        field.adjustsFontForContentSizeCategory = true
        field.setContentCompressionResistancePriority(.defaultLow, for: .horizontal)
        field.setContentHuggingPriority(.required, for: .vertical)
        field.delegate = context.coordinator
        field.addTarget(context.coordinator, action: #selector(Coordinator.changed), for: .editingChanged)
        return field
    }

    func updateUIView(_ field: UITextField, context: Context) {
        context.coordinator.text = $text
        if field.window != nil || field.text?.isEmpty != false, field.text != text { field.text = text }
    }

    func makeCoordinator() -> Coordinator { Coordinator(text: $text) }

    final class Coordinator: NSObject, UITextFieldDelegate {
        var text: Binding<String>
        init(text: Binding<String>) { self.text = text }
        @objc func changed(_ field: UITextField) { text.wrappedValue = field.text ?? "" }
        func textFieldShouldReturn(_ field: UITextField) -> Bool { field.resignFirstResponder() }
    }
}

private final class SelfClearingField: UITextField {
    private var kept: String?

    override func willMove(toWindow next: UIWindow?) {
        if next == nil, window != nil {
            (kept, text, isSecureTextEntry) = (text, "", false)
        } else if next != nil, let back = kept {
            // The screen is shown again, such as after a cancelled confirmation.
            (kept, isSecureTextEntry, text) = (nil, true, back)
        }
        super.willMove(toWindow: next)
    }
}
