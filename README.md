<div align="center">

**English** · [Deutsch](docs/README.de.md) · [Polski](docs/README.pl.md) · [Українська](docs/README.uk.md) · [Русский](docs/README.ru.md)

# Bitrix Shift

**Share files over a local network, P2P, Tor, BitTorrent or ngrok**

[**Download v0.1.2 for Windows x64**](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/v0.1.2/Bitrix-Shift-v0.1.2-Windows-x64.zip) · [SHA-256](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/v0.1.2/SHA256SUMS.txt) · [All releases](https://github.com/0xDEADCA7/Bitrix-Shift/releases)

<img src="docs/screenshots/en-send.png" width="31%" alt="Send files and choose a transfer method"> <img src="docs/screenshots/en-receive.png" width="31%" alt="Receive files by link or QR code"> <img src="docs/screenshots/en-settings.png" width="31%" alt="Language and privacy settings">

</div>

Bitrix Shift is a native Windows app built with Rust and egui. Drop files or a folder into the window and share a link or QR code. For repeat transfers, add the recipient to your contacts. You can also remove metadata and hide file names before sending.

## Get started

Extract the ZIP and run **`Bitrix.exe`**. No installation is required. The executable is unsigned.

The interface starts in Russian. Click the sliders icon and choose **English** from the first dropdown (**Язык**). The change takes effect immediately and is saved for future launches.

## Send your first files

1. Open Bitrix Shift on two computers connected to the same network. On the first computer, select **Send → LAN**, add files and click **Create link**.
2. Share the link or QR code. If PIN protection is on, send the PIN separately. Keep the sender’s window open until the transfer finishes.
3. On the second computer, select **Receive**, paste the link or scan the QR code, then click **Connect**. Enter the PIN if prompted, review the files and destination folder, and click **Download**.

## Choose a transfer method

| Method | When to use it | What the recipient needs |
| --- | --- | --- |
| P2P | A direct QUIC connection between two computers | Bitrix Shift |
| LAN | Both devices are on the same local network | Bitrix Shift or a browser if browser access is enabled |
| Torrent | Share with several recipients using a magnet link | Bitrix Shift with a PIN, any compatible torrent client without one |
| Tor | Share through a temporary onion service | Bitrix Shift or Tor Browser |
| ngrok | Use a tunnel with the sender’s ngrok token | Bitrix Shift or a browser if browser access is enabled |

Tor and BitTorrent are built in. Public networks require internet access.

**Privacy:** Browser downloads over LAN and ngrok lack end-to-end encryption. For sensitive files, disable **Allow browser access** and use Bitrix Shift on both devices. See [who can see addresses and file contents (Russian)](docs/guide.ru.md#кто-что-видит).

## Build from source

On Windows, install Rust with Cargo, a linker, CMake and native C/C++ build tools. The tested toolchain is Rust 1.99.1 with the `x86_64-pc-windows-gnu` target. Run these commands in PowerShell from the repository root.

```powershell
cargo build --release --locked --bin bitrix
cargo run --release --locked --bin bitrix
```

The default output is `target/release/bitrix.exe`. If you hit the Windows path length limit, set `CARGO_TARGET_DIR` to a short path before building. Both libraries are included in this repository.

## Project structure

| Rust crate | Purpose |
| --- | --- |
| [bitrix](src/lib.rs) | Transfer engine, contacts, file handling, desktop UI and browser downloads |
| [bitrix-ui](crates/bitrix-ui/README.md) | Native egui widgets, themes, fonts, icons and animations |
| [bitrix-pace](crates/bitrix-pace/README.md) | QUIC congestion control for Quinn |

The following guides are in Russian: [User guide and CLI examples](docs/guide.ru.md) · [Architecture](ARCHITECTURE.md) · [Development and testing](CONTRIBUTING.md) · [Privacy and security](SECURITY.md)

[GNU General Public License v3.0](LICENSE)
