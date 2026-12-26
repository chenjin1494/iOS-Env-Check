import UIKit

/// Subclasses UIWindow to observe non-invasive UITouch telemetry (skipping secure inputs)
/// for AUTO-03 / AUTO-06 / AUTO-07 / AUTO-08 / AUTO-09 / AUTO-10.
public final class TelemetryWindow: UIWindow {
    public override func sendEvent(_ event: UIEvent) {
        InteractionMonitor.shared.ingest(event: event, in: self)
        super.sendEvent(event)
    }
}
