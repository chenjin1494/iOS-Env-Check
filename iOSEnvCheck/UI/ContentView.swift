import SwiftUI

public struct ContentView: View {
    @StateObject private var coordinator = ScanCoordinator.shared

    public init() {
        Theme.configureAppearance()
    }

    public var body: some View {
        TabView {
            OverviewView(coordinator: coordinator)
                .tabItem {
                    Label("总览", systemImage: "gauge.medium")
                }

            ChecksListView(coordinator: coordinator)
                .tabItem {
                    Label("检测项", systemImage: "checklist")
                }

            CarrierView(coordinator: coordinator)
                .tabItem {
                    Label("载体", systemImage: "shippingbox")
                }

            HardwareMatrixView(coordinator: coordinator)
                .tabItem {
                    Label("硬件", systemImage: "cpu")
                }

            ToolsView(coordinator: coordinator)
                .tabItem {
                    Label("工具", systemImage: "slider.horizontal.3")
                }
        }
        .tint(Theme.accent)
        .onAppear {
            InteractionMonitor.shared.markScreenAppeared()
        }
    }
}
