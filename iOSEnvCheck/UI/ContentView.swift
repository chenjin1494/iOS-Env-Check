import SwiftUI

public struct ContentView: View {
    @StateObject private var coordinator = ScanCoordinator.shared

    public init() {}

    public var body: some View {
        TabView {
            OverviewView(coordinator: coordinator)
                .tabItem {
                    Label("总览", systemImage: "shield.lefthalf.filled")
                }

            ChecksListView(coordinator: coordinator)
                .tabItem {
                    Label("检测项", systemImage: "checklist")
                }

            CarrierView(coordinator: coordinator)
                .tabItem {
                    Label("载体", systemImage: "doc.badge.gearshape")
                }

            HardwareMatrixView(coordinator: coordinator)
                .tabItem {
                    Label("硬件", systemImage: "cpu")
                }

            ToolsView(coordinator: coordinator)
                .tabItem {
                    Label("工具", systemImage: "wrench.and.screwdriver")
                }
        }
        .onAppear {
            InteractionMonitor.shared.markScreenAppeared()
        }
    }
}
