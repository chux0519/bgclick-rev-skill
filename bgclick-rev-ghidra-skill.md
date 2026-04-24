---
name: bgclick-rev-ghidra
description: Reverse-engineer a macOS background-click implementation with Ghidra 12 instead of IDA, then reproduce the behaviour in Swift using public APIs plus dlsym for CGEventSetWindowLocation.
---

# Background-Click Reverse Engineering With Ghidra

This is the Ghidra replacement workflow for `bgclick-rev-skill.md`.

Use local Ghidra:

```sh
/Users/yongsheng/ZT/apps/ghidra_12.0.4_PUBLIC/ghidraRun
/Users/yongsheng/ZT/apps/ghidra_12.0.4_PUBLIC/support/analyzeHeadless
```

IDA-specific assumptions from the original skill are replaced as follows:

| Original | Ghidra replacement |
|---|---|
| IDA Pro database | Ghidra project |
| IDA MCP | Ghidra GUI, headless scripts, or manual CodeBrowser workflow |
| Hex-Rays decompile | Ghidra Decompiler window |
| `xrefs_to` | Symbol Tree, References, or right-click `Show References To` |
| `imports_query` | Symbol Tree `Imports`, `nm -u`, `otool -Iv` |
| per-function `sub_<addr>.md` | manually export decompiler snippets and evidence to `research/sub_<addr>-<label>.md` |

## Goal

Produce:

- `research/SHARED-CONTEXT.md`
- `research/findings/*.md`
- `research/sub_<addr>-*.md`
- `research/frame-map.md`
- `research/FINAL-REPORT.md`
- a Swift reproduction of background clicks on macOS.

The target implementation pattern to verify is:

1. Create an `NSEvent` mouse event.
2. Convert it to `CGEvent`.
3. Set CGEvent integer fields `3`, `7`, `91`, `92`.
4. Set screen location with `CGEventSetLocation`.
5. Convert screen point to window-local point and call private `CGEventSetWindowLocation` via `dlsym`.
6. If target app is backgrounded, set `CGEventFlags.maskCommand`.
7. Post with `CGEvent.postToPid(pid)`.

## Phase 0 - Triage

Find the app executable:

```sh
APP=/path/to/Target.app
/usr/libexec/PlistBuddy -c 'Print :CFBundleExecutable' "$APP/Contents/Info.plist"
file "$APP/Contents/MacOS/"*
codesign -d --entitlements - "$APP/Contents/MacOS/<exe>"
nm -u "$APP/Contents/MacOS/<exe>" | rg '_CGEvent|_AXUIElement|_CGWindowList|_dlsym|_dlopen|_objc_msgSend'
otool -Iv "$APP/Contents/MacOS/<exe>" | rg 'CGEvent|NSEvent|CGWindow|AXUIElement|dlsym|dyld'
strings -a "$APP/Contents/MacOS/<exe>" | rg -i 'Dispatch click|mouseEventWithType|CGEvent|WindowLocation|postToPid|CGWindow|AXUI'
```

Record:

- executable path
- architecture
- bundle ID
- entitlements
- imported symbols
- relevant strings

Write `research/SHARED-CONTEXT.md`.

## Phase 1 - Import Into Ghidra

GUI path:

1. Run `ghidraRun`.
2. Create a non-shared project.
3. Import the Mach-O executable.
4. Let analysis run with default analyzers enabled.
5. Open CodeBrowser.
6. Open `Window -> Decompiler`.

Headless import:

```sh
GHIDRA=/Users/yongsheng/ZT/apps/ghidra_12.0.4_PUBLIC
mkdir -p ghidra-project
"$GHIDRA/support/analyzeHeadless" "$PWD/ghidra-project" bgclick \
  -import "$APP/Contents/MacOS/<exe>" \
  -overwrite
```

## Phase 2 - Find The Click Path

In Ghidra, search in this order:

1. `Search -> For Strings...`
2. Search for known log strings, especially:

```text
Dispatch click
mouseEventWithType
CGEventSetWindowLocation
postToPid
CGWindowListCopyWindowInfo
```

3. For each hit, use `Show References To`.
4. Follow callers until you reach the dispatch function.
5. Save evidence to `research/findings/phase1-call-site-map.md`.

If imports are missing because the binary uses a dyld hash resolver, search for:

```text
_dyld_image_count
_dyld_get_image_header
_dyld_get_image_name
LC_SYMTAB
__LINKEDIT
```

The real CGEvent APIs may be resolved dynamically, so absence from `nm -u` is not proof of absence.

## Phase 3 - Map The Synthesizer

In the likely synthesizer function, verify calls equivalent to:

- `+[NSEvent mouseEventWithType:location:modifierFlags:timestamp:windowNumber:context:eventNumber:clickCount:pressure:]`
- `-[NSEvent CGEvent]`
- `CGEventSetIntegerValueField`
- `CGEventSetLocation`
- `CGEventGetLocation`
- `CGEventSetFlags`
- `CGEventSetTimestamp`
- `CGEventPostToPid`

For Swift async code, Ghidra often shows a chain of small continuation functions and one larger function. Build `research/frame-map.md` by recording frame offsets written by each continuation.

Every decompiled function you rely on must get one evidence file:

```text
research/sub_<addr>-<label>.md
```

Each file should contain:

- one-line verdict
- function address
- callers and callees
- trimmed decompiler excerpt
- Swift-level interpretation

## Phase 4 - Verify CGEvent Fields

Look for explicit integer field writes:

| Field | Meaning | Expected value |
|---:|---|---|
| 3 | `kCGMouseEventButtonNumber` | button index |
| 7 | `kCGMouseEventSubtype` | `3` |
| 91 | `kCGMouseEventWindowUnderMousePointer` | `CGWindowID` |
| 92 | `kCGMouseEventWindowUnderMousePointerThatCanHandleThisEvent` | same `CGWindowID` |

Write `research/findings/cgevent-fields.md`.

## Phase 5 - Verify Location Pipeline

Expected order:

1. screen-space point
2. `CGEventSetLocation(event, screenPoint)`
3. `CGEventGetLocation(event)` or Swift `event.location`
4. subtract target window rect origin
5. `CGEventSetWindowLocation(event, windowLocalPoint)`

`CGEventSetWindowLocation` is private and should be called through a dynamically resolved function pointer.

## Phase 6 - Verify Background Flag

Expected logic:

```swift
if !NSRunningApplication(processIdentifier: pid).isActive {
    event.flags = .maskCommand
}
```

Important constant:

```text
CGEventFlags.maskCommand = 0x00100000
```

Do not confuse it with `kCGEventFlagMaskNonCoalesced = 0x00000100`.

## Phase 7 - Swift Reproduction

Minimal implementation shape:

```swift
import AppKit
import CoreGraphics

typealias CGEventSetWindowLocationFn = @convention(c) (CGEvent, CGPoint) -> Void

let mouseEventSubtypeField = CGEventField(rawValue: 7)!
let windowUnderMousePointerField = CGEventField(rawValue: 91)!
let windowCanHandleEventField = CGEventField(rawValue: 92)!

func cgEventSetWindowLocation() -> CGEventSetWindowLocationFn? {
    guard let sym = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "CGEventSetWindowLocation") else {
        return nil
    }
    return unsafeBitCast(sym, to: CGEventSetWindowLocationFn.self)
}

func firstWindowID(for pid: pid_t) -> CGWindowID? {
    guard let list = CGWindowListCopyWindowInfo([.optionOnScreenOnly], kCGNullWindowID) as? [[String: Any]] else {
        return nil
    }
    return list.first { info in
        (info[kCGWindowOwnerPID as String] as? pid_t) == pid
    }.flatMap { info in
        info[kCGWindowNumber as String] as? CGWindowID
    }
}

func postBackgroundClick(pid: pid_t, windowID: CGWindowID, windowFrame: CGRect, screenPoint: CGPoint, clickCount: Int = 1) {
    guard let nsEvent = NSEvent.mouseEvent(
        with: .leftMouseDown,
        location: screenPoint,
        modifierFlags: [],
        timestamp: ProcessInfo.processInfo.systemUptime,
        windowNumber: Int(windowID),
        context: nil,
        eventNumber: 0,
        clickCount: clickCount,
        pressure: 1.0
    ), let down = nsEvent.cgEvent else {
        return
    }

    let setWindowLocation = cgEventSetWindowLocation()
    let windowLocal = CGPoint(x: screenPoint.x - windowFrame.origin.x, y: screenPoint.y - windowFrame.origin.y)

    down.setIntegerValueField(.mouseEventButtonNumber, value: 0)
    down.setIntegerValueField(mouseEventSubtypeField, value: 3)
    down.setIntegerValueField(windowUnderMousePointerField, value: Int64(windowID))
    down.setIntegerValueField(windowCanHandleEventField, value: Int64(windowID))
    down.location = screenPoint
    setWindowLocation?(down, windowLocal)

    if NSRunningApplication(processIdentifier: pid)?.isActive == false {
        down.flags = .maskCommand
    }

    down.postToPid(pid)

    guard let upEvent = NSEvent.mouseEvent(
        with: .leftMouseUp,
        location: screenPoint,
        modifierFlags: [],
        timestamp: ProcessInfo.processInfo.systemUptime,
        windowNumber: Int(windowID),
        context: nil,
        eventNumber: 0,
        clickCount: clickCount,
        pressure: 0.0
    ), let up = upEvent.cgEvent else {
        return
    }

    up.setIntegerValueField(.mouseEventButtonNumber, value: 0)
    up.setIntegerValueField(mouseEventSubtypeField, value: 3)
    up.setIntegerValueField(windowUnderMousePointerField, value: Int64(windowID))
    up.setIntegerValueField(windowCanHandleEventField, value: Int64(windowID))
    up.location = screenPoint
    setWindowLocation?(up, windowLocal)
    if NSRunningApplication(processIdentifier: pid)?.isActive == false {
        up.flags = .maskCommand
    }
    up.postToPid(pid)
}
```

Notes:

- This uses public APIs except `CGEventSetWindowLocation`, which is private and dynamically resolved.
- The process needs Accessibility permission for reliable event posting.
- Screen Recording permission may be needed only if your discovery path uses window screenshots or some window-list metadata on newer macOS.
- App Sandbox is not appropriate for this reproduction.

## Phase 8 - Runtime Test

Build a simple target app with a 500x500 red window and a tap counter. Keep the target app in the background and run the clicker.

Record each run in `impl-research.md`:

```text
run <n> windowNumber=<id> screen=(x,y) windowLocal=(x,y) isActive=<bool> result=<pass|fail>
```

Pass criteria:

- target counter increments
- clicker remains frontmost
- target `NSApp.isActive` remains false
- target may receive `NSWindowDidBecomeKeyNotification`

## Limits Of Ghidra For This Task

Ghidra is enough to replace IDA for this research, but expect these differences:

- Swift async state machines are harder to read than in a tuned IDA workflow.
- Objective-C selector calls may require more manual xref work.
- Dynamic dyld hash resolvers require manual recognition unless you script them.
- Function names and types will need cleanup before the decompiler output becomes readable.
