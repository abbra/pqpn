#!/usr/bin/env swift
// pqpn-macos-input.swift — Minimal CoreGraphics CGEventPost helper for
// PQPN's macOS console screenshare host (`MacOsDesktopBridge`).
//
// Keeps `#![forbid(unsafe_code)]` intact in `pqpn-screenshare` by isolating
// macOS CoreGraphics/ApplicationServices calls in a tiny companion binary.
//
// Compile natively on macOS:
//   swiftc -O contrib/macos/pqpn-macos-input.swift -o pqpn-macos-input
//
// Usage:
//   pqpn-macos-input [--display <index>]
//
// Protocol:
//   stdout on startup: `dims <logical_width> <logical_height>\n`
//   stdin commands (one per line):
//     move <x> <y>
//     button <1..5> <0|1> <x> <y>
//     wheel <v|h> <steps>
//     key <vk> <0|1>

import ApplicationServices
import CoreGraphics
import Foundation

func resolveDisplay() -> CGDirectDisplayID {
    var requestedIndex = 0
    let args = CommandLine.arguments
    var idx = 1
    while idx < args.count {
        if args[idx] == "--display", idx + 1 < args.count, let parsed = Int(args[idx + 1]), parsed >= 0 {
            requestedIndex = parsed
            idx += 2
        } else {
            idx += 1
        }
    }
    var displayCount: UInt32 = 0
    if CGGetActiveDisplayList(0, nil, &displayCount) == .success, displayCount > 0 {
        var displays = [CGDirectDisplayID](repeating: 0, count: Int(displayCount))
        if CGGetActiveDisplayList(displayCount, &displays, &displayCount) == .success,
            requestedIndex < Int(displayCount)
        {
            return displays[requestedIndex]
        }
    }
    return CGMainDisplayID()
}

// Emit the selected display's logical bounds (in points) for Retina-accurate scaling.
let targetDisplay = resolveDisplay()
let bounds = CGDisplayBounds(targetDisplay)
let logicalW = max(1, Int(bounds.width.rounded()))
let logicalH = max(1, Int(bounds.height.rounded()))
print("dims \(logicalW) \(logicalH)")
fflush(stdout)

if !AXIsProcessTrusted() {
    fputs(
        "pqpn-macos-input: Accessibility permission not yet granted; "
            + "grant permission in System Settings -> Privacy & Security -> Accessibility.\n",
        stderr
    )
    fflush(stderr)
}

var pressedButtons: UInt32 = 0
var lastPoint = CGPoint(x: bounds.origin.x, y: bounds.origin.y)

func clampedPoint(x: Double, y: Double) -> CGPoint? {
    guard x.isFinite, y.isFinite else { return nil }
    let maxX = max(0.0, Double(bounds.width) - 1.0)
    let maxY = max(0.0, Double(bounds.height) - 1.0)
    let cx = min(max(0.0, x), maxX)
    let cy = min(max(0.0, y), maxY)
    return CGPoint(x: bounds.origin.x + cx, y: bounds.origin.y + cy)
}

func postMouseMove(x: Double, y: Double) {
    guard let pt = clampedPoint(x: x, y: y) else { return }
    lastPoint = pt
    let type: CGEventType
    let btn: CGMouseButton
    if (pressedButtons & (1 << 1)) != 0 {
        type = .leftMouseDragged
        btn = .left
    } else if (pressedButtons & (1 << 3)) != 0 {
        type = .rightMouseDragged
        btn = .right
    } else if (pressedButtons & (1 << 2)) != 0 {
        type = .otherMouseDragged
        btn = .center
    } else {
        type = .mouseMoved
        btn = .left
    }
    if let ev = CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: pt, mouseButton: btn) {
        ev.post(tap: .cghidEventTap)
    }
}

func postMouseButtonAtPoint(button: Int, pressed: Bool, pt: CGPoint) {
    guard (1...5).contains(button) else { return }
    lastPoint = pt
    let mask: UInt32 = 1 << UInt32(button)
    if pressed {
        pressedButtons |= mask
    } else {
        pressedButtons &= ~mask
    }
    let eventType: CGEventType
    let cgBtn: CGMouseButton
    var otherBtnNum: Int64? = nil
    switch button {
    case 1:
        eventType = pressed ? .leftMouseDown : .leftMouseUp
        cgBtn = .left
    case 3:
        eventType = pressed ? .rightMouseDown : .rightMouseUp
        cgBtn = .right
    case 2:
        eventType = pressed ? .otherMouseDown : .otherMouseUp
        cgBtn = .center
    case 4:
        eventType = pressed ? .otherMouseDown : .otherMouseUp
        cgBtn = .center
        otherBtnNum = 3
    case 5:
        eventType = pressed ? .otherMouseDown : .otherMouseUp
        cgBtn = .center
        otherBtnNum = 4
    default:
        return
    }
    if let ev = CGEvent(mouseEventSource: nil, mouseType: eventType, mouseCursorPosition: pt, mouseButton: cgBtn) {
        if let num = otherBtnNum {
            ev.setIntegerValueField(.mouseEventButtonNumber, value: num)
        }
        ev.post(tap: .cghidEventTap)
    }
}

func postMouseButton(button: Int, pressed: Bool, x: Double, y: Double) {
    guard let pt = clampedPoint(x: x, y: y) else { return }
    postMouseButtonAtPoint(button: button, pressed: pressed, pt: pt)
}

func postWheel(horizontal: Bool, steps: Int32) {
    let clampedSteps = max(-120, min(120, steps))
    let lines = clampedSteps * 3
    if let ev = CGEvent(
        scrollWheelEvent2Source: nil,
        units: .line,
        wheelCount: horizontal ? 2 : 1,
        wheel1: horizontal ? 0 : lines,
        wheel2: horizontal ? lines : 0,
        wheel3: 0
    ) {
        ev.post(tap: .cghidEventTap)
    }
}

func postKey(vk: CGKeyCode, pressed: Bool) {
    guard vk <= 127 else { return }
    if let ev = CGEvent(keyboardEventSource: nil, virtualKey: vk, keyDown: pressed) {
        ev.post(tap: .cghidEventTap)
    }
}

while let line = readLine() {
    let parts = line.split(separator: " ")
    guard let op = parts.first else { continue }
    switch op {
    case "move":
        if parts.count >= 3, let x = Double(parts[1]), let y = Double(parts[2]) {
            postMouseMove(x: x, y: y)
        }
    case "button":
        if parts.count >= 5,
            let b = Int(parts[1]),
            let p = Int(parts[2]),
            (1...5).contains(b),
            (0...1).contains(p),
            let x = Double(parts[3]),
            let y = Double(parts[4])
        {
            postMouseButton(button: b, pressed: p == 1, x: x, y: y)
        }
    case "wheel":
        if parts.count >= 3, (parts[1] == "v" || parts[1] == "h"), let steps = Int32(parts[2]) {
            postWheel(horizontal: parts[1] == "h", steps: steps)
        }
    case "key":
        if parts.count >= 3,
            let vk = UInt16(parts[1]),
            vk <= 127,
            let p = Int(parts[2]),
            (0...1).contains(p)
        {
            postKey(vk: CGKeyCode(vk), pressed: p == 1)
        }
    default:
        break
    }
}

// Release any mouse buttons still held when the viewer disconnects.
for b in 1...5 {
    if (pressedButtons & (1 << UInt32(b))) != 0 {
        postMouseButtonAtPoint(button: b, pressed: false, pt: lastPoint)
    }
}
