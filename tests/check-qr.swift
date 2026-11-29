// swift tests/check-qr.swift <directory produced by nodwarden --snapshot>
import AppKit
import Vision

let dir = URL(fileURLWithPath: CommandLine.arguments[1])
func readQR(_ name: String) throws -> (String, CGFloat) {
    let file = dir.appendingPathComponent(name + ".png")
    let request = VNDetectBarcodesRequest()
    request.symbologies = [.qr]
    try VNImageRequestHandler(url: file).perform([request])
    guard let qr = request.results?.first, let value = qr.payloadStringValue,
          let image = NSImage(contentsOf: file) else { fatalError("Unreadable QR: " + name) }
    return (value, qr.boundingBox.width * image.size.width)
}
let compact = try readQR("mobile-scan"), large = try readQR("mobile-scan-large")
precondition(compact.0.hasPrefix("nodwarden:pair:2:") && compact.0 == large.0 && large.1 >= 2 * compact.1)
print("Both rendered codes decode to the same invitation; enlarged code is at least twice as wide.")
