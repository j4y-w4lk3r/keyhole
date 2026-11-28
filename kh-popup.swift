// kh-popup (23/11/2026): a small translucent keyhole window while keyhole waits for the Token2 touch.
// Shows the keyhole owl (~/.local/share/kh/kh-owl.png) pulsing and "Touch the Token2"; when `keyhole session` says unlocked it turns into
// an open lock, "Unlocked", and fades out. Gives up after 2 min. Never takes the keyboard focus;
// a click closes it. Only one at a time.
//   kh-popup ["message"]
import Cocoa

let keyhole = NSString(string: "~/.local/bin/keyhole").expandingTildeInPath
let message = CommandLine.arguments.count > 1 ? CommandLine.arguments[1] : "Touch the Token2"

func session() -> String {
    let p = Process(); p.executableURL = URL(fileURLWithPath: keyhole); p.arguments = ["session"]
    let out = Pipe(); p.standardOutput = out; p.standardError = FileHandle.nullDevice
    guard (try? p.run()) != nil else { return "off" }
    p.waitUntilExit()
    let s = String(data: out.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
    return s.trimmingCharacters(in: .whitespacesAndNewlines)
}

// one popup at a time
let lockPath = NSString(string: "~/.cache/keyhole/popup.lock").expandingTildeInPath
let lockFD = open(lockPath, O_CREAT | O_RDWR, 0o600)
if lockFD < 0 || flock(lockFD, LOCK_EX | LOCK_NB) != 0 { exit(0) }

final class Panel: NSPanel {
    override var canBecomeKey: Bool { false }
    override var canBecomeMain: Bool { false }
}

final class App: NSObject, NSApplicationDelegate {
    var panel: Panel!
    var icon: NSImageView!
    var title: NSTextField!
    var subtitle: NSTextField!
    var started = Date()
    var done = false

    func applicationDidFinishLaunching(_ n: Notification) {
        let w: CGFloat = 400, h: CGFloat = 380
        let screen = NSScreen.main?.visibleFrame ?? NSRect(x: 0, y: 0, width: 1440, height: 900)
        let frame = NSRect(x: screen.midX - w / 2, y: screen.midY - h / 2 + screen.height * 0.12, width: w, height: h)
        panel = Panel(contentRect: frame, styleMask: [.borderless, .nonactivatingPanel], backing: .buffered, defer: false)
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.level = .statusBar
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary]
        panel.ignoresMouseEvents = false
        panel.isMovableByWindowBackground = true

        let blur = NSVisualEffectView(frame: NSRect(x: 0, y: 0, width: w, height: h))
        blur.material = .hudWindow
        blur.blendingMode = .behindWindow
        blur.state = .active
        // real rounded corners: a mask (a layer corner radius does not clip the blur on macOS)
        let r: CGFloat = 34
        let mask = NSImage(size: NSSize(width: 2 * r + 1, height: 2 * r + 1), flipped: false) { rect in
            NSColor.black.setFill(); NSBezierPath(roundedRect: rect, xRadius: r, yRadius: r).fill(); return true }
        mask.capInsets = NSEdgeInsets(top: r, left: r, bottom: r, right: r)
        mask.resizingMode = .stretch
        blur.maskImage = mask
        panel.contentView = blur
        let border = NSView(frame: blur.bounds)
        border.wantsLayer = true
        border.layer?.cornerRadius = r
        border.layer?.borderWidth = 1
        border.layer?.borderColor = NSColor.white.withAlphaComponent(0.16).cgColor
        blur.addSubview(border)

        let owl = NSImage(contentsOfFile: NSString(string: "~/.local/share/kh/kh-owl.png").expandingTildeInPath)
        icon = NSImageView(frame: NSRect(x: (w - 200) / 2, y: 132, width: 200, height: 200))
        icon.imageScaling = .scaleProportionallyUpOrDown
        if let owl = owl { icon.image = owl } else {
            icon.symbolConfiguration = .init(pointSize: 80, weight: .light)
            icon.image = NSImage(systemSymbolName: "lock.fill", accessibilityDescription: "keyhole")
            icon.contentTintColor = NSColor(calibratedRed: 0.96, green: 0.78, blue: 0.36, alpha: 1)
        }
        icon.wantsLayer = true
        blur.addSubview(icon)

        title = label("keyhole", size: 26, weight: .semibold, alpha: 0.95, y: 84)
        subtitle = label(message, size: 16, weight: .regular, alpha: 0.75, y: 50)
        blur.addSubview(title)
        blur.addSubview(subtitle)

        let click = NSClickGestureRecognizer(target: self, action: #selector(close))
        blur.addGestureRecognizer(click)

        panel.alphaValue = 0
        panel.orderFrontRegardless()
        NSAnimationContext.runAnimationGroup { c in c.duration = 0.25; panel.animator().alphaValue = 0.9 }  // a little see-through
        pulse()

        Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { [weak self] t in
            guard let self = self, !self.done else { t.invalidate(); return }
            if session() == "unlocked" { t.invalidate(); self.finish(ok: true) }
            else if Date().timeIntervalSince(self.started) > 120 { t.invalidate(); self.finish(ok: false) }
        }
    }

    func label(_ s: String, size: CGFloat, weight: NSFont.Weight, alpha: CGFloat, y: CGFloat) -> NSTextField {
        let l = NSTextField(labelWithString: s)
        l.font = .systemFont(ofSize: size, weight: weight)
        l.textColor = NSColor.white.withAlphaComponent(alpha)
        l.alignment = .center
        l.frame = NSRect(x: 10, y: y, width: 380, height: size + 12)
        return l
    }

    func pulse() {
        guard let layer = icon.layer else { return }
        layer.anchorPoint = CGPoint(x: 0.5, y: 0.5)
        layer.position = CGPoint(x: icon.frame.midX, y: icon.frame.midY)
        let a = CABasicAnimation(keyPath: "opacity")
        a.fromValue = 1.0; a.toValue = 0.45; a.duration = 0.9
        a.autoreverses = true; a.repeatCount = .infinity
        a.timingFunction = CAMediaTimingFunction(name: .easeInEaseOut)
        layer.add(a, forKey: "pulse")
    }

    func finish(ok: Bool) {
        done = true
        icon.layer?.removeAllAnimations()
        // the owl stays; a small open (green) or crossed (red) lock appears on its chest
        let badge = NSImageView(frame: NSRect(x: icon.frame.maxX - 52, y: icon.frame.minY - 4, width: 52, height: 52))
        badge.symbolConfiguration = .init(pointSize: 34, weight: .semibold)
        badge.image = NSImage(systemSymbolName: ok ? "lock.open.fill" : "lock.slash.fill", accessibilityDescription: nil)
        badge.contentTintColor = ok ? NSColor(calibratedRed: 0.45, green: 0.85, blue: 0.55, alpha: 1)
                                    : NSColor(calibratedRed: 0.95, green: 0.45, blue: 0.40, alpha: 1)
        icon.superview?.addSubview(badge)
        subtitle.textColor = badge.contentTintColor
        subtitle.stringValue = ok ? "Unlocked" : "Not unlocked (no touch in 2 min)"
        DispatchQueue.main.asyncAfter(deadline: .now() + (ok ? 1.2 : 4)) { self.close() }
    }

    @objc func close() {
        NSAnimationContext.runAnimationGroup({ c in c.duration = 0.3; panel.animator().alphaValue = 0 },
                                             completionHandler: { NSApp.terminate(nil) })
    }
}

let app = NSApplication.shared
app.setActivationPolicy(.accessory)
let delegate = App()
app.delegate = delegate
app.run()
