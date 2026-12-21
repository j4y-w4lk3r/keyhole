#!/bin/bash
# installs kh-lockwatch: tells Karabiner when the screen is locked (for the hold-F + J lock-screen layer)
set -e
cd "$(dirname "$0")"
swiftc -O -o ~/.local/bin/kh-lockwatch kh-lockwatch.swift
cp kh-lockwatch.swift ~/.local/bin/kh-lockwatch.swift
sed "s|@HOME@|$HOME|g" ../../kh/macos/launchd/com.j4y.kh-lockwatch.plist > ~/Library/LaunchAgents/com.j4y.kh-lockwatch.plist   # 21/12/2026: one plist, in kh/macos/launchd
launchctl bootout gui/$(id -u)/com.j4y.kh-lockwatch 2>/dev/null || true
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.j4y.kh-lockwatch.plist
sleep 2; launchctl print gui/$(id -u)/com.j4y.kh-lockwatch | grep -E '^\s*(state|pid) ='
echo "kh-lockwatch installed"
