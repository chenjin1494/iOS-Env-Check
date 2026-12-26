import SwiftUI

public enum Theme {
    public static func color(for level: RiskLevel) -> Color {
        switch level {
        case .incomplete: return .secondary
        case .safe: return Color.green
        case .low: return Color.blue
        case .medium: return Color.orange
        case .high: return Color.red
        }
    }

    public static func color(for status: CheckStatus) -> Color {
        switch status {
        case .notRun, .notApplicable, .observation: return .secondary
        case .unavailable, .insufficientData: return .orange
        case .clean: return Color.green
        case .hit: return Color.red
        case .carrierNote: return Color.purple
        case .skippedPermission: return Color.orange
        case .skippedEntitlement: return Color.indigo
        case .skippedOffline: return Color.gray
        case .sandboxBlocked: return Color.teal
        case .errorAPI: return Color.pink
        }
    }

    public static func color(for strength: SignalStrength) -> Color {
        switch strength {
        case .info: return Color.secondary
        case .weak: return Color.blue
        case .medium: return Color.orange
        case .strong: return Color(red: 0.92, green: 0.35, blue: 0.15)
        case .critical: return Color.red
        }
    }
}

public struct BadgeView: View {
    public let text: String
    public let color: Color

    public var body: some View {
        Text(text)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .foregroundColor(color)
            .background(color.opacity(0.14))
            .clipShape(Capsule())
    }
}

public struct CardModifier: ViewModifier {
    public func body(content: Content) -> some View {
        content
            .padding(14)
            .background(Color(UIColor.secondarySystemGroupedBackground))
            .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

extension View {
    public func diagnosticCard() -> some View {
        modifier(CardModifier())
    }
}
