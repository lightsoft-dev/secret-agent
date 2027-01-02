import SwiftUI
import SecretAgentKit

struct AccessSummary: View {
    let computer: String
    let waiting: Int
    let leases: [Lease]
    let now: Date

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 4) {
                Label(computer.isEmpty ? "This Mac" : computer, systemImage: "laptopcomputer")
                    .font(.system(size: 12, weight: .semibold)).foregroundStyle(Color.panelDim)
                    .lineLimit(1).truncationMode(.middle)
                Text(waiting == 0 ? "No requests waiting" : "\(waiting) request\(waiting == 1 ? "" : "s") waiting")
                    .font(.panelTitle).kerning(-0.7)
                Text(leases.isEmpty ? "No active leases" : "\(leases.count) active lease\(leases.count == 1 ? "" : "s")")
                    .font(.callout).foregroundStyle(Color.muted)
            }
            Spacer(minLength: 0)
            dial
        }
        .padding(.horizontal, 18).padding(.vertical, 12)
        .background(Color.panel, in: RoundedRectangle(cornerRadius: 13))
    }

    // The earliest expiry drives the dial. Each lease has its own exact time below.
    private var dial: some View {
        let next = leases.min { $0.expiresAt < $1.expiresAt }
        let fraction = next?.fractionLeft(at: now) ?? 0
        return ZStack {
            ForEach(0..<48, id: \.self) { tick in
                Rectangle()
                    .fill(Double(tick) < fraction * 48 ? Color.detail : Color.inactive)
                    .frame(width: 1.8, height: tick.isMultiple(of: 4) ? 8 : 5)
                    .frame(height: 74, alignment: .top)
                    .rotationEffect(.degrees(Double(tick) * 7.5))
            }
            Image(systemName: next == nil ? "lock" : "lock.open")
                .foregroundStyle(Color.action).font(.system(size: 22, weight: .medium))
        }
        .frame(width: 74, height: 74).accessibilityHidden(true)
    }
}

struct RequestCard: View {
    let item: Waiting
    @ObservedObject var vault: MacVault
    var review: ((MacRequest) -> Void)?

    var body: some View {
        let local = vault.localRequest(for: item)
        HStack(spacing: 10) {
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 7) {
                    Circle().fill(Color.warning).frame(width: 7, height: 7)
                    Text(local == nil ? "Review on your phone" : "Review on Mac or phone")
                        .font(.system(size: 14, weight: .bold))
                }
                Text(verbatim: item.secret).font(.keyName)
                Text(verbatim: "\(item.mode.uppercased()) · \(item.target)")
                Text(verbatim: "\(item.session) · \(item.asksFor)")
                if !item.reason.isEmpty {
                    // The requester wrote this: marked as its words, not the app's.
                    Text(verbatim: "Agent’s words: “\(item.reason)”").lineLimit(3).padding(.top, 2)
                }
            }
            .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
            if let local, let review {
                Button { review(local) } label: {
                    HStack(spacing: 6) {
                        Text("Review")
                        Image(systemName: "chevron.right").font(.caption).accessibilityHidden(true)
                    }
                        .padding(.horizontal, 10).padding(.vertical, 7)
                        .overlay(RoundedRectangle(cornerRadius: 8).strokeBorder(Color.warning))
                }.buttonStyle(LinkButton(color: .warning)).fixedSize()
            }
        }
        .fixedSize(horizontal: false, vertical: true)
        .foregroundStyle(Color.warning).padding(12)
        .background(Color.warningTint, in: RoundedRectangle(cornerRadius: 10))
    }
}

struct ActiveAccess: View {
    @ObservedObject var model: Model

    var body: some View {
        let leases = model.activeLeases
        VStack(alignment: .leading, spacing: 9) {
            SectionHead(title: "Active access") {
                if leases.count > 1 {
                    Button("End all") { model.revokeAll() }.buttonStyle(LinkButton(color: .danger)).disabled(model.busy)
                }
            }
            if leases.isEmpty {
                Text("No keys in use on this Mac.").font(.callout).foregroundStyle(Color.muted)
            }
            ForEach(leases) { lease in
                LeaseRow(lease: lease, now: model.now, busy: model.busy) { model.revoke(secret: lease.secret) }
            }
        }
    }
}

private struct LeaseRow: View {
    let lease: Lease
    let now: Date
    let busy: Bool
    let revoke: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .firstTextBaseline) {
                Text(verbatim: lease.secret).font(.system(size: 14, design: .monospaced))
                Spacer()
                Text(clock(lease.expiresAt - now.timeIntervalSince1970))
                    .font(.system(.body, design: .monospaced)).foregroundStyle(Color.action).fixedSize()
            }
            GeometryReader { geo in
                Capsule().fill(Color.line)
                    .overlay(alignment: .leading) {
                        Capsule().fill(Color.detail).frame(width: geo.size.width * lease.fractionLeft(at: now))
                    }
            }.frame(height: 5).accessibilityHidden(true)
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(verbatim: "\(lease.target) · \(lease.mode.uppercased())")
                    Text("\(lease.session) · \(lease.uses) use\(lease.uses == 1 ? "" : "s")\(lease.maxUses.map { " of \($0)" } ?? "")")
                        .font(.caption)
                }.font(.callout).foregroundStyle(Color.muted)
                Spacer()
                Button("End access", action: revoke).buttonStyle(LinkButton(color: .danger))
                    .disabled(busy).fixedSize().help("End all leases for \(lease.secret)")
            }
        }
    }
}
