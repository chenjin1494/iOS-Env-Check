import SwiftUI

public struct ContentView: View {
    @StateObject private var coordinator = ScanCoordinator.shared
    @Environment(\.horizontalSizeClass) private var horizontalSizeClass
    @State private var selectedSection: AppSection = .overview

    public init() {
        Theme.configureAppearance()
    }

    public var body: some View {
        Group {
            if horizontalSizeClass == .regular {
                iPadShellView(coordinator: coordinator, selection: $selectedSection)
            } else {
                iPhoneTabShell
            }
        }
        .tint(Theme.accent)
        .onAppear {
            InteractionMonitor.shared.markScreenAppeared()
        }
    }

    private var iPhoneTabShell: some View {
        TabView(selection: $selectedSection) {
            OverviewView(coordinator: coordinator)
                .tabItem {
                    Label(AppSection.overview.title, systemImage: AppSection.overview.symbol)
                }
                .tag(AppSection.overview)

            ChecksListView(coordinator: coordinator)
                .tabItem {
                    Label(AppSection.checks.title, systemImage: AppSection.checks.symbol)
                }
                .tag(AppSection.checks)

            CarrierView(coordinator: coordinator)
                .tabItem {
                    Label(AppSection.carrier.title, systemImage: AppSection.carrier.symbol)
                }
                .tag(AppSection.carrier)

            HardwareMatrixView(coordinator: coordinator)
                .tabItem {
                    Label(AppSection.hardware.title, systemImage: AppSection.hardware.symbol)
                }
                .tag(AppSection.hardware)

            ToolsView(coordinator: coordinator)
                .tabItem {
                    Label(AppSection.tools.title, systemImage: AppSection.tools.symbol)
                }
                .tag(AppSection.tools)
        }
    }
}
