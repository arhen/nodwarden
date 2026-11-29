import SwiftUI

/// State colours, deeper than the bright brand amber so a dot never reads as part of the logo.
enum Tint {
    static let brand = Color(red: 0.92, green: 0.62, blue: 0.05)
    static let ok = Color(red: 0.16, green: 0.62, blue: 0.33)
    static let warn = Color(red: 0.89, green: 0.40, blue: 0.10)
    static let bad = Color(red: 0.85, green: 0.20, blue: 0.20)
}

/// "Nod" in the brand amber, "Warden" in white, as in the logo.
struct Wordmark: View {
    var size: CGFloat = 15
    var body: some View {
        (Text("Nod").foregroundColor(Tint.brand) + Text("Warden"))
            .font(.system(size: size, weight: .heavy))
            .tracking(-0.2)
            .accessibilityLabel("NodWarden")
    }
}

let springSwap = Animation.spring(response: 0.28, dampingFraction: 0.9)

struct Segmented: View {
    let options: [String]
    let selected: Int
    let pick: (Int) -> Void
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
#if os(iOS)
    @ScaledMetric private var tabHeight: CGFloat = 44
    private let tabFont = Font.subheadline.weight(.semibold)
#else
    private let tabHeight: CGFloat = 26
    private let tabFont = Font.system(size: 12.5, weight: .semibold)
#endif
    @Namespace private var ns
    var body: some View {
        HStack(spacing: 2) {
            ForEach(Array(options.enumerated()), id: \.offset) { i, t in
                Button { pick(i) } label: {
                    Text(t).font(tabFont)
                        .foregroundStyle(i == selected ? .black : .white.opacity(0.7))
                        .frame(maxWidth: .infinity).frame(minHeight: tabHeight)
                        .background {
                            if i == selected { Capsule().fill(.white).matchedGeometryEffect(id: "tab", in: ns) }
                        }
                        .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(i == selected ? .isSelected : [])
            }
        }
        .padding(3)
        .background(.white.opacity(0.1), in: Capsule())
        .animation(reduceMotion ? nil : springSwap, value: selected)
    }
}

struct Tile: View {
    let symbol: String
    var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: 8, style: .continuous).fill(.white.opacity(0.1))
            Image(systemName: symbol).font(.system(size: 13, weight: .semibold))
        }
        .frame(width: 30, height: 30)
    }
}

struct SectionLabel<Action: View>: View {
    let text: String
    @ViewBuilder var action: Action
    var body: some View {
        HStack {
            Text(text.uppercased())
#if os(iOS)
                .font(.caption.weight(.semibold))
#else
                .font(.system(size: 10.5, weight: .semibold))
#endif
                .tracking(0.6)
                .foregroundStyle(.white.opacity(0.56))
            Spacer()
            action
        }
        .padding(.horizontal, 4)
    }
}

struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(spacing: 0) { content }
            .background(.white.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

struct Pill: ButtonStyle {
    enum Kind { case primary, quiet, danger }
    static let dangerText = Color(red: 1, green: 0.45, blue: 0.45)
    let kind: Kind
    var flat = false
    var compact = false
    var height: CGFloat = 30
    init(_ kind: Kind, flat: Bool = false, compact: Bool = false, height: CGFloat = 30) {
        self.kind = kind; self.flat = flat; self.compact = compact; self.height = height
    }

    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var fill: Color {
        switch kind {
        case .primary: return .white
        case .quiet: return .white.opacity(0.14)
        case .danger: return .red.opacity(0.18)
        }
    }

    func makeBody(configuration c: Configuration) -> some View {
        c.label
#if os(iOS)
            .font(.body.weight(.semibold))
#else
            .font(.system(size: 13, weight: .semibold))
#endif
            .foregroundStyle(kind == .primary ? Color.black : (kind == .danger ? Pill.dangerText : .white))
            .padding(.leading, compact ? 4 : 16)
            .padding(.trailing, compact ? 12 : (flat ? 6 : 16))
            .frame(minHeight: height)
            .background(flat ? Color.clear : fill, in: Capsule())
            .opacity(!enabled ? 0.45 : c.isPressed ? 0.8 : 1)
            .scaleEffect(c.isPressed && !reduceMotion ? 0.96 : 1)
            .animation(.easeOut(duration: 0.1), value: c.isPressed)
            .contentShape(Capsule())
    }
}

struct StatusBadge: View {
    let title: String
    let color: Color
    var body: some View {
        Text(title)
#if os(iOS)
            .font(.caption.weight(.bold))
#else
            .font(.system(size: 10.5, weight: .bold))
#endif
            .foregroundStyle(color).padding(.horizontal, 8).frame(minHeight: 20)
            .background(color.opacity(0.14), in: Capsule())
    }
}
