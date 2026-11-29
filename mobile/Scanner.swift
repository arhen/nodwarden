import SwiftUI
import VisionKit
import AVFoundation

struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void
    let failed: () -> Void
    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])],
                                               isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        Task { @MainActor in
            guard await AVCaptureDevice.requestAccess(for: .video),
                  DataScannerViewController.isAvailable else { failed(); return }
            do { try scanner.startScanning() } catch { failed() }
        }
        return scanner
    }
    func updateUIViewController(_ vc: DataScannerViewController, context: Context) { context.coordinator.scanner = self }
    static func dismantleUIViewController(_ vc: DataScannerViewController, coordinator: Coordinator) { vc.stopScanning() }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var scanner: Scanner
        var consumed = false
        init(_ scanner: Scanner) { self.scanner = scanner }
        func dataScanner(_ controller: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
            for case let .barcode(item) in addedItems {
                guard !consumed, let text = item.payloadStringValue, (try? Invitation(qr: text)) != nil else { continue }
                consumed = true
                controller.stopScanning()
                scanner.found(text)
                return
            }
        }
        func dataScanner(_ controller: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            scanner.failed()
        }
    }
}
