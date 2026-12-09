# MacCleaner

A native macOS (14+) cleanup and app uninstaller utility built with SwiftUI and an `SMAppService` privileged helper.

## Features

- **System Junk**: Transparent, rule-based scanning (`Resources/rules.json`) for caches, logs, Xcode junk, and per-user Darwin temporary caches. Running apps' caches are downgraded to `review` and never pre-selected.
- **Uninstaller**: Matches app leftovers across `~/Library`, `/Library`, and installer receipts (`pkgutil`) by bundle ID, team ID, and app name, while excluding sibling apps (e.g., Chrome vs Chrome Canary) and MacCleaner itself.
- **Safe by default**: User items are moved to the Trash (`FileManager.trashItem`); system items are moved by the root helper to a recoverable quarantine (`/Library/Application Support/MacCleaner/Quarantine`). System paths and personal folders (`Desktop`, `Documents`, `Downloads`, etc.) are hard-blocked.

## Build & Test

```bash
# Run unit tests
swift test

# Build and sign MacCleaner.app (uses available Apple Development / Developer ID cert, or ad-hoc)
./scripts/build_app.sh

# Install to /Applications
ditto build/MacCleaner.app /Applications/MacCleaner.app
```

## CLI Verification Modes

- `MacCleaner --dry-run-report` — output JSON scan & protection report without modifying files
- `MacCleaner --fda-probe` — check Full Disk Access status
- `MacCleaner --helper-status` — print `SMAppService` helper registration status
- `MacCleanerHelper --selftest-sandbox <tmp-dir>` — run sandboxed policy/quarantine/restore self-test
