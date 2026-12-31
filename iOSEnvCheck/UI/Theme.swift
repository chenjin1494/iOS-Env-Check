import SwiftUI
import UIKit

public enum Theme {
    public static let accent = adaptive(light: (0.01, 0.36, 0.73), dark: (0.31, 0.75, 1.00))
    public static let safe = adaptive(light: (0.00, 0.45, 0.34), dark: (0.24, 0.90, 0.71))
    public static let low = accent
    public static let medium = adaptive(light: (0.65, 0.36, 0.00), dark: (1.00, 0.75, 0.32))
    public static let strong = adaptive(light: (0.76, 0.26, 0.05), dark: (1.00, 0.56, 0.34))
    public static let high = adaptive(light: (0.76, 0.13, 0.23), dark: (1.00, 0.47, 0.53))
    public static let carrier = adaptive(light: (0.39, 0.28, 0.74), dark: (0.72, 0.64, 1.00))
    public static let teal = adaptive(light: (0.00, 0.43, 0.47), dark: (0.27, 0.85, 0.83))
    public static let indigo = adaptive(light: (0.28, 0.31, 0.73), dark: (0.60, 0.65, 1.00))

    public static let canvas = adaptive(light: (0.944, 0.960, 0.979), dark: (0.028, 0.048, 0.094))
    public static let sidebar = adaptive(light: (0.980, 0.988, 1.00), dark: (0.046, 0.072, 0.13))
    public static let card = adaptive(light: (1, 1, 1), dark: (0.070, 0.108, 0.18))
    public static let elevated = adaptive(light: (0.928, 0.949, 0.975), dark: (0.113, 0.166, 0.252))
    static let mint = Color(red: 0.18, green: 0.98, blue: 0.79)
    static let sky = Color(red: 0.22, green: 0.76, blue: 1)
    static let action = Color(red: 0.01, green: 0.34, blue: 0.72)

    static func onNavy(_ level: RiskLevel) -> Color {
        switch level {
        case .safe: return mint
        case .low: return sky
        case .medium: return Color(red: 1, green: 0.78, blue: 0.34)
        case .high: return Color(red: 1, green: 0.49, blue: 0.52)
        case .incomplete: return Color(red: 0.77, green: 0.84, blue: 0.94)
        }
    }

    public static let hairline = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(white: 1.0, alpha: 0.085)
            : UIColor(white: 0.0, alpha: 0.065)
    })
    public static let cardShadow = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(white: 0.0, alpha: 0.28)
            : UIColor(red: 0.02, green: 0.13, blue: 0.31, alpha: 0.055)
    })

    public static func adaptive(light: (CGFloat, CGFloat, CGFloat),
                                dark: (CGFloat, CGFloat, CGFloat)) -> Color {
        Color(UIColor { traits in
            let c = traits.userInterfaceStyle == .dark ? dark : light
            return UIColor(red: c.0, green: c.1, blue: c.2, alpha: 1.0)
        })
    }

    public static func color(for level: RiskLevel) -> Color {
        switch level {
        case .incomplete: return adaptive(light: (0.30, 0.37, 0.47), dark: (0.71, 0.78, 0.88))
        case .safe: return safe
        case .low: return low
        case .medium: return medium
        case .high: return high
        }
    }

    public static func symbol(for level: RiskLevel) -> String {
        switch level {
        case .incomplete: return "exclamationmark.circle.fill"
        case .safe: return "checkmark.seal.fill"
        case .low: return "info.circle.fill"
        case .medium: return "exclamationmark.triangle.fill"
        case .high: return "xmark.octagon.fill"
        }
    }

    public static func color(for status: CheckStatus) -> Color {
        switch status {
        case .notRun, .notApplicable, .observation: return .secondary
        case .unavailable, .insufficientData: return medium
        case .clean: return safe
        case .hit: return high
        case .carrierNote: return carrier
        case .skippedPermission: return medium
        case .skippedEntitlement: return indigo
        case .skippedOffline: return Color(UIColor.systemGray)
        case .sandboxBlocked: return teal
        case .errorAPI: return Color(UIColor.systemPink)
        }
    }

    public static func symbol(for status: CheckStatus) -> String {
        switch status {
        case .clean: return "checkmark.circle.fill"
        case .hit: return "exclamationmark.circle.fill"
        case .carrierNote: return "doc.badge.gearshape.fill"
        case .skippedPermission: return "hand.raised.slash.fill"
        case .skippedEntitlement: return "key.slash.fill"
        case .skippedOffline: return "wifi.slash"
        case .sandboxBlocked: return "lock.shield.fill"
        case .errorAPI: return "bolt.trianglebadge.exclamationmark.fill"
        case .notRun: return "minus.circle"
        case .insufficientData: return "chart.bar.xaxis"
        case .unavailable: return "questionmark.circle"
        case .notApplicable: return "slash.circle"
        case .observation: return "eye.fill"
        }
    }

    public static func color(for strength: SignalStrength) -> Color {
        switch strength {
        case .info: return .secondary
        case .weak: return low
        case .medium: return medium
        case .strong: return strong
        case .critical: return high
        }
    }

    public static func gradient(for color: Color) -> LinearGradient {
        LinearGradient(
            colors: [color, color.opacity(0.96)],
            startPoint: .topLeading,
            endPoint: .bottomTrailing
        )
    }

    @MainActor
    public static func configureAppearance() {
        let tab = UITabBarAppearance()
        tab.configureWithDefaultBackground()
        tab.backgroundEffect = UIBlurEffect(style: .systemChromeMaterial)
        tab.shadowColor = UIColor { traits in
            traits.userInterfaceStyle == .dark
                ? UIColor(white: 1.0, alpha: 0.08)
                : UIColor(white: 0.0, alpha: 0.08)
        }
        UITabBar.appearance().standardAppearance = tab
        UITabBar.appearance().scrollEdgeAppearance = tab

        let nav = UINavigationBarAppearance()
        nav.configureWithDefaultBackground()
        nav.backgroundEffect = UIBlurEffect(style: .systemChromeMaterial)
        nav.shadowColor = .clear
        UINavigationBar.appearance().standardAppearance = nav
        UINavigationBar.appearance().compactAppearance = nav
        let scrollNav = UINavigationBarAppearance()
        scrollNav.configureWithTransparentBackground()
        UINavigationBar.appearance().scrollEdgeAppearance = scrollNav
    }
}

struct EnvMark: View {
    let size: CGFloat

    @MainActor
    private static let cachedImage: UIImage? = {
        if let asset = UIImage(named: "EnvMark") {
            return asset
        }
        if let path = Bundle.main.path(forResource: "EnvMark", ofType: "png"),
           let image = UIImage(contentsOfFile: path) {
            return image
        }
        return nil
    }()

    var body: some View {
        Group {
            if let image = Self.cachedImage {
                Image(uiImage: image)
                    .resizable()
            } else {
                Image("EnvMark")
                    .resizable()
            }
        }
        .frame(width: size, height: size)
        .clipShape(RoundedRectangle(cornerRadius: size * 0.235, style: .continuous))
        .accessibilityHidden(true)
    }
}

// Concentric arcs echo the app icon without encoding any scan data.
struct InstrumentPanel: View {
    var body: some View {
        ZStack {
            LinearGradient(colors: [Color(red: 0.025, green: 0.068, blue: 0.225),
                                    Color(red: 0.035, green: 0.16, blue: 0.34),
                                    Color(red: 0.00, green: 0.29, blue: 0.37)],
                           startPoint: .topLeading, endPoint: .bottomTrailing)
            Canvas { context, size in
                let center = CGPoint(x: size.width * 1.08, y: size.height * 1.32)
                for index in 0..<12 {
                    let radius = size.height * 0.47 + CGFloat(index) * 9
                    var arc = Path()
                    arc.addArc(center: center, radius: radius, startAngle: .degrees(180),
                               endAngle: .degrees(270), clockwise: false)
                    context.stroke(arc, with: .color(Theme.mint.opacity(0.10)), lineWidth: 0.8)
                }
            }
        }
        .accessibilityHidden(true)
    }
}

extension View {
    func instrumentPanel() -> some View {
        self.foregroundColor(.white)
            .background(InstrumentPanel())
            .clipShape(RoundedRectangle(cornerRadius: 24, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: 24, style: .continuous)
                .strokeBorder(Color.white.opacity(0.12), lineWidth: 1))
            .shadow(color: Theme.cardShadow, radius: 12, y: 6)
    }
}

public struct BadgeView: View {
    public let text: String
    public let color: Color
    public var icon: String? = nil

    public init(text: String, color: Color, icon: String? = nil) {
        self.text = text
        self.color = color
        self.icon = icon
    }

    public var body: some View {
        HStack(spacing: 4) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: 9, weight: .bold))
            }
            Text(text)
                .font(.caption2.weight(.semibold))
                .lineLimit(1)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3.5)
        .foregroundColor(color)
        .background(color.opacity(0.105))
        .clipShape(Capsule())
    }
}

public struct IconChip: View {
    public let symbol: String
    public let color: Color
    public var size: CGFloat = 30

    public init(symbol: String, color: Color, size: CGFloat = 30) {
        self.symbol = symbol
        self.color = color
        self.size = size
    }

    public var body: some View {
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(color.opacity(0.105))
            Image(systemName: symbol)
                .font(.system(size: size * 0.46, weight: .semibold))
                .foregroundColor(color)
        }
        .frame(width: size, height: size)
    }
}

public struct CardModifier: ViewModifier {
    public var tint: Color? = nil
    public var padding: CGFloat = 15

    public func body(content: Content) -> some View {
        content
            .padding(padding)
            .background(
                ZStack {
                    Theme.card
                    if let tint {
                        LinearGradient(
                            colors: [tint.opacity(0.055), tint.opacity(0.0)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    }
                }
            )
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(tint.map { $0.opacity(0.20) } ?? Theme.hairline, lineWidth: 0.5)
            )
            .shadow(color: Theme.cardShadow, radius: 10, x: 0, y: 4)
    }
}

extension View {
    public func diagnosticCard(tint: Color? = nil, padding: CGFloat = 15) -> some View {
        modifier(CardModifier(tint: tint, padding: padding))
    }
}

public struct SectionHeaderView: View {
    public let title: String
    public let symbol: String
    public var color: Color = Theme.accent
    public var trailing: String? = nil

    public init(_ title: String, symbol: String, color: Color = Theme.accent, trailing: String? = nil) {
        self.title = title
        self.symbol = symbol
        self.color = color
        self.trailing = trailing
    }

    public var body: some View {
        HStack(spacing: 8) {
            Image(systemName: symbol)
                .font(.subheadline.weight(.semibold))
                .foregroundColor(color)
            Text(title)
                .font(.headline)
                .accessibilityAddTraits(.isHeader)
                .foregroundColor(.primary)
            Spacer()
            if let trailing {
                Text(trailing)
                    .font(.caption.monospacedDigit())
                    .foregroundColor(.secondary)
            }
        }
    }
}

struct RingGauge: View {
    let score: Int
    let color: Color
    let size: CGFloat
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let fraction = CGFloat(min(100, max(0, score))) / 100
        let style = StrokeStyle(lineWidth: size * 0.075, lineCap: .round)
        ZStack {
            Circle()
                .trim(from: 0, to: 0.75)
                .stroke(Color.white.opacity(0.17), style: style)
                .rotationEffect(.degrees(135))
            Circle()
                .trim(from: 0, to: 0.75 * fraction)
                .stroke(color, style: style)
                .rotationEffect(.degrees(135))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.45), value: score)
            ForEach(0...20, id: \.self) { tick in
                Capsule()
                    .fill(Color.white.opacity(tick.isMultiple(of: 5) ? 0.8 : 0.36))
                    .frame(width: 1.4, height: tick.isMultiple(of: 5) ? 6 : 3)
                    .offset(y: -size * 0.39)
                    .rotationEffect(.degrees(-135 + Double(tick) * 13.5))
            }
            Circle()
                .fill(color)
                .frame(width: size * 0.095, height: size * 0.095)
                .offset(y: -size / 2)
                .rotationEffect(.degrees(-135 + 270 * Double(fraction)))
                .animation(reduceMotion ? nil : .easeOut(duration: 0.45), value: score)
            Text("\(score)")
                .font(.system(size: size * 0.32, weight: .bold, design: .rounded))
                .monospacedDigit()
            Text("风险分")
                .font(.system(size: size * 0.108, weight: .medium))
                .foregroundColor(.white.opacity(0.8))
                .offset(y: size * 0.31)
        }
        .frame(width: size, height: size)
        .padding(5)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("风险分")
        .accessibilityValue("\(score) 分，满分 100 分")
    }
}

public struct CopyButton: View {
    public let value: String
    @State private var copied = false

    public init(value: String) {
        self.value = value
    }

    public var body: some View {
        Button {
            UIPasteboard.general.string = value
            let gen = UIImpactFeedbackGenerator(style: .light)
            gen.impactOccurred()
            withAnimation(.easeInOut(duration: 0.18)) { copied = true }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.4) {
                withAnimation(.easeInOut(duration: 0.18)) { copied = false }
            }
        } label: {
            Image(systemName: copied ? "checkmark" : "doc.on.doc")
                .font(.caption2.weight(.semibold))
                .foregroundColor(copied ? Theme.safe : .secondary)
                .padding(6)
                .background((copied ? Theme.safe : Color.secondary).opacity(0.10))
                .clipShape(Circle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("复制")
    }
}

public struct MetricTile: View {
    public let title: String
    public let value: String
    public let symbol: String
    public let color: Color

    public var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack(spacing: 5) {
                Image(systemName: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(color)
                    .accessibilityHidden(true)
                Text(title)
                    .font(.caption.weight(.medium))
                    .foregroundColor(.secondary)
                    .lineLimit(2)
                    .minimumScaleFactor(0.8)
            }
            Text(value)
                .font(.system(.title3, design: .rounded).weight(.bold))
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.65)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .diagnosticCard(padding: 12)
        .accessibilityElement(children: .combine)
    }
}

public struct DiagnosticKVRow: View {
    public let key: String
    public let value: String
    public var monospaced: Bool = true
    public var copyable: Bool = false
    public var valueColor: Color = .primary

    public var body: some View {
        HStack(alignment: .top, spacing: 10) {
            VStack(alignment: .leading, spacing: 3) {
                Text(key)
                    .font(.caption)
                    .foregroundColor(.secondary)
                Text(value.isEmpty ? "—" : value)
                    .font(monospaced ? .system(.footnote, design: .monospaced) : .subheadline)
                    .foregroundColor(value.isEmpty ? .secondary : valueColor)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 4)
            if copyable && !value.isEmpty {
                CopyButton(value: value)
            }
        }
        .padding(.vertical, 3)
    }
}

public struct CopyableCodeBlock: View {
    public let text: String

    public var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Text(text.isEmpty ? "—" : text)
                .font(.system(.caption, design: .monospaced))
                .foregroundColor(.primary)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
            if !text.isEmpty {
                CopyButton(value: text)
            }
        }
        .padding(10)
        .background(Theme.elevated)
        .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
}

public struct PrimaryActionButtonStyle: ButtonStyle {
    public var color: Color = Theme.action
    @Environment(\.isEnabled) private var enabled

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundColor(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 11)
            .background(
                LinearGradient(
                    colors: [color, color.opacity(0.96)],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .opacity(enabled ? (configuration.isPressed ? 0.85 : 1.0) : 0.5)
            .scaleEffect(configuration.isPressed ? 0.985 : 1.0)
            .animation(.easeOut(duration: 0.14), value: configuration.isPressed)
    }
}

public struct EmptyStateCard: View {
    public let symbol: String
    public let title: String
    public let subtitle: String
    public var showProgress: Bool = false

    public var body: some View {
        VStack(spacing: 12) {
            if showProgress {
                ProgressView()
                    .scaleEffect(1.15)
                    .padding(.bottom, 4)
            } else {
                IconChip(symbol: symbol, color: Theme.accent, size: 46)
            }
            Text(title)
                .font(.headline)
                .foregroundColor(.primary)
            Text(subtitle)
                .font(.subheadline)
                .foregroundColor(.secondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 44)
        .padding(.horizontal, 24)
        .diagnosticCard()
    }
}
