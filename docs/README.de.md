<div align="center">

[English](../README.md) · **Deutsch** · [Polski](README.pl.md) · [Українська](README.uk.md) · [Русский](README.ru.md)

# Bitrix Shift

**Dateien über das lokale Netzwerk, P2P, Tor, BitTorrent oder ngrok teilen**

[**Version 0.1.0 für Windows x64 herunterladen**](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/v0.1.0/Bitrix-Shift-v0.1.0-Windows-x64.zip) · [SHA-256](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/v0.1.0/SHA256SUMS.txt) · [Alle Versionen](https://github.com/0xDEADCA7/Bitrix-Shift/releases)

<img src="screenshots/de-send.png" width="31%" alt="Dateien senden und Übertragungsweg wählen"> <img src="screenshots/de-receive.png" width="31%" alt="Dateien per Link oder QR-Code empfangen"> <img src="screenshots/de-settings.png" width="31%" alt="Sprache und Privatsphäre einstellen">

</div>

Bitrix Shift ist eine native Windows-Anwendung auf Basis von Rust und egui. Ziehe Dateien oder einen Ordner ins Fenster und teile den Link oder QR-Code. Für regelmäßige Übertragungen kannst du die andere Person als Kontakt hinzufügen. Vor dem Senden kannst du Metadaten entfernen und Dateinamen verbergen.

## Erste Schritte

Entpacke die ZIP-Datei und starte **`Bitrix.exe`**. Eine Installation ist nicht erforderlich. Die ausführbare Datei ist nicht digital signiert.

Beim ersten Start ist die Oberfläche auf Russisch. Klicke auf das Symbol mit den Schiebereglern und wähle im ersten Dropdown-Menü (**Язык**) die Option **Deutsch**. Die Auswahl wird sofort übernommen und gespeichert.

## Dateien zum ersten Mal übertragen

1. Öffne Bitrix Shift auf zwei Computern im selben Netzwerk. Wähle auf dem ersten Computer **Senden → LAN**, füge Dateien hinzu und klicke auf **Link erstellen**.
2. Teile den Link oder QR-Code. Wenn der PIN-Schutz aktiviert ist, übermittle die PIN getrennt. Lass das Fenster auf dem ersten Computer geöffnet, bis die Übertragung abgeschlossen ist.
3. Wähle auf dem zweiten Computer **Empfangen**, füge den Link ein oder scanne den QR-Code und klicke auf **Verbinden**. Gib bei Bedarf die PIN ein. Prüfe die Dateiliste und den Zielordner und klicke auf **Herunterladen**.

## Übertragungsweg wählen

| Methode | Einsatz | Auf der Empfängerseite |
| --- | --- | --- |
| P2P | Direkte QUIC-Verbindung zwischen zwei Computern | Bitrix Shift |
| LAN | Beide Geräte im selben lokalen Netzwerk | Bitrix Shift oder ein Browser bei aktiviertem Browserzugriff |
| Torrent | Dateien per Magnet-Link mit mehreren Personen teilen | Mit PIN ist Bitrix Shift erforderlich. Ohne PIN genügt ein kompatibler Torrent-Client |
| Tor | Übertragung über einen temporären Onion-Dienst | Bitrix Shift oder Tor Browser |
| ngrok | Tunnel mit dem Token des Absenders | Bitrix Shift oder ein Browser bei aktiviertem Browserzugriff |

Tor und BitTorrent sind integriert. Für öffentliche Netze ist eine Internetverbindung erforderlich.

**Datenschutz.** Browser-Downloads über LAN und ngrok sind nicht Ende-zu-Ende-verschlüsselt. Deaktiviere für vertrauliche Dateien den **Browserzugriff** und verwende auf beiden Geräten Bitrix Shift. [Wer kann Adressen und Dateiinhalte sehen? (Russisch)](guide.ru.md#кто-что-видит)

## Aus dem Quellcode bauen

Installiere unter Windows Rust mit Cargo, einen Linker, CMake und die C/C++-Build-Werkzeuge. Getestet wurde Rust 1.99.1 mit dem Zielsystem `x86_64-pc-windows-gnu`. Öffne PowerShell im Stammverzeichnis des Repositorys.

```powershell
cargo build --release --locked --bin bitrix
cargo run --release --locked --bin bitrix
```

Die ausführbare Datei liegt standardmäßig unter `target/release/bitrix.exe`. Falls ein Pfad zu lang ist, setze `CARGO_TARGET_DIR` vor dem Build auf einen kurzen Pfad. Beide Bibliotheken sind im Repository enthalten.

## Projektstruktur

| Rust-Paket | Aufgabe |
| --- | --- |
| [bitrix](../src/lib.rs) | Übertragungen, Kontakte, Dateiverarbeitung, Desktop-Oberfläche und Browser-Downloads |
| [bitrix-ui](../crates/bitrix-ui/README.md) | egui-Komponenten, Designs, Schriftarten, Symbole und Animationen |
| [bitrix-pace](../crates/bitrix-pace/README.md) | QUIC-Überlaststeuerung für Quinn |

Weiterführende Dokumentation auf Russisch · [Handbuch und CLI-Beispiele](guide.ru.md) · [Architektur](../ARCHITECTURE.md) · [Entwicklung und Tests](../CONTRIBUTING.md) · [Datenschutz und Sicherheit](../SECURITY.md)

[GNU General Public License v3.0](../LICENSE)
