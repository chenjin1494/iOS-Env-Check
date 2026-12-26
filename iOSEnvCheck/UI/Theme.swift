import SwiftUI
import UIKit

public enum Theme {
    public static let accent = adaptive(light: (0.14, 0.42, 0.88), dark: (0.33, 0.62, 1.0))
    public static let safe = adaptive(light: (0.09, 0.60, 0.41), dark: (0.22, 0.80, 0.56))
    public static let low = adaptive(light: (0.18, 0.48, 0.90), dark: (0.36, 0.64, 1.0))
    public static let medium = adaptive(light: (0.84, 0.49, 0.06), dark: (0.96, 0.65, 0.24))
    public static let strong = adaptive(light: (0.87, 0.31, 0.14), dark: (0.98, 0.44, 0.26))
    public static let high = adaptive(light: (0.82, 0.20, 0.24), dark: (1.0, 0.37, 0.40))
    public static let carrier = adaptive(light: (0.45, 0.31, 0.84), dark: (0.63, 0.52, 1.0))
    public static let teal = adaptive(light: (0.06, 0.56, 0.58), dark: (0.22, 0.76, 0.78))
    public static let indigo = adaptive(light: (0.34, 0.33, 0.78), dark: (0.52, 0.52, 0.96))

    public static let canvas = Color(UIColor.systemGroupedBackground)
    public static let sidebar = adaptive(light: (0.955, 0.960, 0.975), dark: (0.075, 0.080, 0.095))
    public static let card = Color(UIColor.secondarySystemGroupedBackground)
    public static let elevated = Color(UIColor.tertiarySystemGroupedBackground)
    public static let hairline = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(white: 1.0, alpha: 0.085)
            : UIColor(white: 0.0, alpha: 0.065)
    })
    public static let cardShadow = Color(UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(white: 0.0, alpha: 0.28)
            : UIColor(white: 0.0, alpha: 0.045)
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
        case .incomplete: return .secondary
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
            colors: [color.opacity(0.92), color],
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
        .background(color.opacity(0.13))
        .overlay(
            Capsule().strokeBorder(color.opacity(0.22), lineWidth: 0.6)
        )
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
                .fill(color.opacity(0.14))
                .overlay(
                    RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                        .strokeBorder(color.opacity(0.22), lineWidth: 0.6)
                )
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
                            colors: [tint.opacity(0.08), tint.opacity(0.0)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing
                        )
                    }
                }
            )
            .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
            .overlay(
                RoundedRectangle(cornerRadius: 18, style: .continuous)
                    .strokeBorder(tint.map { $0.opacity(0.22) } ?? Theme.hairline, lineWidth: 0.8)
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
                .font(.subheadline.weight(.bold))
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

public struct RingGauge: View {
    public let score: Int
    public let color: Color
    public var size: CGFloat = 96

    public var body: some View {
        let fraction = max(0.0, min(1.0, CGFloat(score) / 100.0))
        ZStack {
            // Subtle outer precision tick ring
            Circle()
                .stroke(color.opacity(0.14), style: StrokeStyle(lineWidth: 2, dash: [2, 6]))
                .frame(width: size + 10, height: size + 10)

            // Base track
            Circle()
                .stroke(color.opacity(0.15), lineWidth: 10)

            // Progress arc
            Circle()
                .trim(from: 0, to: score == 0 ? 0.015 : fraction)
                .stroke(
                    AngularGradient(
                        gradient: Gradient(colors: [color.opacity(0.70), color]),
                        center: .center,
                        startAngle: .degrees(0),
                        endAngle: .degrees(360)
                    ),
                    style: StrokeStyle(lineWidth: 10, lineCap: .round)
                )
                .rotationEffect(.degrees(-90))
                .animation(.spring(response: 0.65, dampingFraction: 0.82), value: score)

            VStack(spacing: 1) {
                Text("\(score)")
                    .font(.system(size: size * 0.31, weight: .bold, design: .rounded))
                    .foregroundColor(color)
                    .monospacedDigit()
                Text("RISK")
                    .font(.system(size: 9, weight: .bold, design: .rounded))
                    .tracking(1.1)
                    .foregroundColor(.secondary)
            }
        }
        .frame(width: size, height: size)
        .padding(6)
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
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                Image(systemName: symbol)
                    .font(.caption.weight(.semibold))
                    .foregroundColor(color)
                Spacer()
            }
            Text(value)
                .font(.system(.title3, design: .rounded).weight(.bold))
                .foregroundColor(.primary)
                .monospacedDigit()
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Text(title)
                .font(.caption2.weight(.medium))
                .foregroundColor(.secondary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(12)
        .background(Theme.card)
        .clipShape(RoundedRectangle(cornerRadius: 15, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 15, style: .continuous)
                .strokeBorder(color.opacity(0.16), lineWidth: 0.8)
        )
        .shadow(color: Theme.cardShadow, radius: 6, x: 0, y: 2)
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
    public var color: Color = Theme.accent

    public func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundColor(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 11)
            .background(
                LinearGradient(
                    colors: [color.opacity(0.92), color],
                    startPoint: .topLeading,
                    endPoint: .bottomTrailing
                )
            )
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .opacity(configuration.isPressed ? 0.85 : 1.0)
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
