<p align="center">
  <img src="assets/icon_mac.png" width="160" height="160" alt="Steamless Icon" />
</p>

<h1 align="center">Steamless</h1>

<p align="center">
  Native Apple Silicon macOS app and CLI for unpacking SteamStub-wrapped Windows executables so compatibility tools like DAISY can run games you own on Mac.
</p>

<p align="center">
  <a href="https://github.com/passs0/steamless/releases/latest"><img src="https://img.shields.io/github/v/release/passs0/steamless?label=Latest%20Release&color=007AFF" alt="Latest Release" /></a>
  <img src="https://img.shields.io/badge/macOS-14.0%2B%20%7C%20Apple%20Silicon-black?logo=apple" alt="macOS 14.0+ Apple Silicon" />
</p>

<p align="center">
  <img src="assets/preview.png" width="680" alt="Steamless" />
</p>

---

## What it does

- **Prepares owned games for macOS translation tools:** Unpacks SteamStub-wrapped `.exe` and `.dll` files (Variants 1.0, 2.0, 2.1, 3.0, and 3.1, 32-bit and 64-bit) so tools like DAISY can lift and run them on Apple Silicon. You still need to own the game on Steam.
- **Runs natively on Apple Silicon:** Written in pure Swift for macOS with no Wine, .NET, or Windows runtime dependencies.
- **Safe non-destructive output:** Leaves the original binary untouched and writes `<filename>.unpacked.exe` alongside it.
- **GUI and CLI included:** Drag and drop `.exe` or `.dll` files into `Steamless.app`, or automate batch unpacking with the `steamless` command-line tool.

## Install

Download **`steamless-v1.0.0.dmg`** from [Releases](https://github.com/passs0/steamless/releases/latest). The disk image includes both `Steamless.app` (drag to `/Applications`) and the `steamless` CLI binary (run directly or copy to your `PATH`, e.g. `/usr/local/bin`).

Or build from source:
```zsh
git clone https://github.com/passs0/steamless.git && cd steamless
./scripts/build_app.sh
```

Launch the macOS app or run the CLI:
```zsh
open dist/Steamless.app
./dist/steamless /path/to/game.exe
```

Run the test suite:
```zsh
swift run steamless-tests
```

## Credits

- Upstream [Steamless](https://github.com/atom0s/Steamless) by atom0s.
- Built with [Google Antigravity](https://antigravity.google) — native Apple Silicon Swift/macOS port, CLI, and SwiftUI app on top of upstream Steamless, steered and tested by hand.
