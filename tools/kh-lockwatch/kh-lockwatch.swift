// kh-lockwatch (2026-11-09): tells Karabiner whether the screen is locked (variable mac_locked 1/0),
// so the lock-screen-only "hold F + J" layer in karabiner.json works. Re-asserts after sleep/wake.
import Foundation
import CoreGraphics
let cli = "/Library/Application Support/org.pqrs/Karabiner-Elements/bin/karabiner_cli"
func locked() -> Bool {
    guard let d = CGSessionCopyCurrentDictionary() as? [String: Any] else { return false }
    return (d["CGSSessionScreenIsLocked"] as? Bool) ?? ((d["CGSSessionScreenIsLocked"] as? Int) == 1)
}
func push(_ l: Bool) {
    let p = Process(); p.executableURL = URL(fileURLWithPath: cli)
    p.arguments = ["--set-variables", "{\"mac_locked\":\(l ? 1 : 0)}"]
    p.standardOutput = FileHandle.nullDevice; p.standardError = FileHandle.nullDevice
    try? p.run(); p.waitUntilExit()
}
var last = locked(); push(last)
var tick = Date(); var resyncAt: Date? = nil
let dnc = DistributedNotificationCenter.default()
dnc.addObserver(forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in last = true; push(true) }
dnc.addObserver(forName: .init("com.apple.screenIsUnlocked"), object: nil, queue: .main) { _ in last = false; push(false) }
Timer.scheduledTimer(withTimeInterval: 0.5, repeats: true) { _ in
    let now = Date()
    if now.timeIntervalSince(tick) > 3 { resyncAt = now.addingTimeInterval(1.5); push(locked()) }  // woke from sleep
    tick = now
    if let r = resyncAt, now >= r { resyncAt = nil; push(locked()) }  // again after Karabiner reloads on wake
    let l = locked(); if l != last { last = l; push(l) }
}
RunLoop.main.run()
