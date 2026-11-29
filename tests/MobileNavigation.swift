import XCTest

@MainActor final class MobileNavigation: XCTestCase {
    func testPadRotation() throws {
        try XCTSkipUnless(UIDevice.current.userInterfaceIdiom == .pad)
        let device = XCUIDevice.shared
        defer { device.orientation = .portrait }
        let app = XCUIApplication()
        device.orientation = .portrait
        app.launch()
        XCTAssertTrue(app.buttons["Scan pairing code"].waitForExistence(timeout: 5))
        device.orientation = .landscapeLeft
        XCTAssertTrue(app.buttons["Scan pairing code"].waitForExistence(timeout: 5))
        XCTAssertEqual(XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in app.frame.width > app.frame.height }, object: nil)], timeout: 5), .completed)
        for tab in ["Requests", "Settings", "History"] {
            app.buttons[tab].firstMatch.tap()
            let ready = tab == "Requests" ? app.buttons["Scan pairing code"] :
                        tab == "Settings" ? app.switches["Start biometrics automatically"] :
                        app.staticTexts["Approved on this device"]
            XCTAssertTrue(ready.waitForExistence(timeout: 3))
            RunLoop.current.run(until: Date.now.addingTimeInterval(0.5))
            let rightEdge = app.buttons["Settings"].firstMatch
            XCTAssertTrue(rightEdge.isHittable)
            XCTAssertGreaterThan(rightEdge.frame.midY, app.frame.midY, "Keep the native tabs below the content")
            XCTAssertTrue(app.frame.contains(rightEdge.frame))
            if tab == "Settings" {
                let toggle = app.switches["Hide names in requests"]
                XCTAssertTrue(toggle.isHittable)
                XCTAssertTrue(app.frame.contains(toggle.frame))
            }
            let image = XCTAttachment(screenshot: XCUIScreen.main.screenshot())
            image.name = "Landscape-" + tab
            image.lifetime = .keepAlways
            add(image)
        }
        device.orientation = .portrait
        XCTAssertTrue(app.staticTexts["Approved on this device"].waitForExistence(timeout: 3))
        XCTAssertEqual(XCTWaiter.wait(for: [XCTNSPredicateExpectation(predicate: NSPredicate { _, _ in app.frame.width < app.frame.height }, object: nil)], timeout: 5), .completed)
    }

    func testTabsAndLocalPrivacy() {
        let app = XCUIApplication()
        app.launch()
        func capture(_ name: String) {
            RunLoop.current.run(until: Date.now.addingTimeInterval(0.5))
            let attachment = XCTAttachment(screenshot: app.screenshot())
            attachment.name = name
            attachment.lifetime = .keepAlways
            add(attachment)
        }
        XCTAssertTrue(app.buttons["Scan pairing code"].waitForExistence(timeout: 5))
        capture("Pairing")
        let settingsTab = app.tabBars.buttons["Settings"].firstMatch
        XCTAssertTrue(settingsTab.isHittable)
        XCTAssertGreaterThan(settingsTab.frame.midY, app.frame.midY)
        settingsTab.tap()
        let history = app.switches["Keep history in memory"]
        XCTAssertTrue(history.exists)
        capture("Settings")
        let initiallyOn = history.value as? String == "1"
        history.coordinate(withNormalizedOffset: CGVector(dx: 0.92, dy: 0.5)).tap()
        XCTAssertNotEqual(history.value as? String, initiallyOn ? "1" : "0")
        app.buttons["History"].firstMatch.tap()
        XCTAssertTrue(app.staticTexts[initiallyOn ? "History is off" : "No approvals yet"].waitForExistence(timeout: 3))
        app.buttons["Settings"].firstMatch.tap()
        history.coordinate(withNormalizedOffset: CGVector(dx: 0.92, dy: 0.5)).tap()
        app.buttons["Requests"].firstMatch.tap()
        XCTAssertTrue(app.buttons["Scan pairing code"].exists)
    }
}
