<div align="center">

[English](../README.md) · [Deutsch](README.de.md) · **Polski** · [Українська](README.uk.md) · [Русский](README.ru.md)

# Bitrix Shift

**Przesyłaj pliki przez sieć lokalną, P2P, Tor, BitTorrent lub ngrok**

[**Pobierz wersję 0.1.1 na Windows x64**](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/v0.1.1/Bitrix-Shift-v0.1.1-Windows-x64.zip) · [SHA-256](https://github.com/0xDEADCA7/Bitrix-Shift/releases/download/v0.1.1/SHA256SUMS.txt) · [Wszystkie wydania](https://github.com/0xDEADCA7/Bitrix-Shift/releases)

<img src="screenshots/pl-send.png" width="31%" alt="Wysyłanie plików i wybór metody transferu"> <img src="screenshots/pl-receive.png" width="31%" alt="Odbieranie plików za pomocą linku lub kodu QR"> <img src="screenshots/pl-settings.png" width="31%" alt="Ustawienia języka i prywatności">

</div>

Bitrix Shift to natywna aplikacja dla systemu Windows napisana w języku Rust z wykorzystaniem egui. Przeciągnij pliki lub folder do okna i przekaż odbiorcy link albo kod QR. Jeśli regularnie wymieniacie pliki, dodajcie się do kontaktów. Przed wysłaniem możesz usunąć metadane i ukryć nazwy plików.

## Pierwsze uruchomienie

Rozpakuj archiwum ZIP i uruchom **`Bitrix.exe`**. Instalacja nie jest potrzebna. Plik wykonywalny nie ma podpisu cyfrowego.

Domyślnym językiem interfejsu jest rosyjski. Kliknij ikonę suwaków i z pierwszej listy rozwijanej (**Язык**) wybierz **Polski**. Aplikacja od razu zmieni język i zapamięta wybór.

## Pierwszy transfer

1. Otwórz Bitrix Shift na dwóch komputerach w tej samej sieci. Na pierwszym wybierz **Wyślij → LAN**, dodaj pliki i kliknij **Utwórz link**.
2. Przekaż odbiorcy link lub kod QR. Jeśli ochrona kodem PIN jest włączona, wyślij PIN osobno. Pozostaw okno nadawcy otwarte do końca transferu.
3. Na drugim komputerze wybierz **Odbierz**, wklej link lub zeskanuj kod QR i kliknij **Połącz**. W razie potrzeby wpisz PIN. Sprawdź listę plików oraz folder docelowy i kliknij **Pobierz**.

## Wybór metody transferu

| Metoda | Zastosowanie | Czego potrzebuje odbiorca |
| --- | --- | --- |
| P2P | Bezpośrednie połączenie QUIC między komputerami | Bitrix Shift |
| LAN | Oba urządzenia w tej samej sieci lokalnej | Bitrix Shift lub przeglądarka, jeśli nadawca zezwolił na dostęp |
| Torrent | Udostępnianie plików wielu osobom za pomocą linku magnet | Z kodem PIN wymagany jest Bitrix Shift. Bez kodu wystarczy zgodny klient torrent |
| Tor | Przesyłanie przez tymczasową usługę onion | Bitrix Shift lub Tor Browser |
| ngrok | Tunel z tokenem ngrok nadawcy | Bitrix Shift lub przeglądarka, jeśli nadawca zezwolił na dostęp |

Obsługa sieci Tor i BitTorrent jest wbudowana. Korzystanie z sieci publicznych wymaga połączenia z internetem.

**Prywatność.** Pobieranie przez przeglądarkę w sieci LAN lub przez ngrok odbywa się bez szyfrowania end-to-end. W przypadku poufnych plików wyłącz opcję **Dostęp w przeglądarce** i użyj Bitrix Shift na obu urządzeniach. [Kto widzi adresy i zawartość plików? (po rosyjsku)](guide.ru.md#кто-что-видит)

## Kompilacja ze źródeł

W systemie Windows zainstaluj Rust z Cargo, linker, CMake oraz narzędzia do kompilacji C/C++. Projekt przetestowano z Rust 1.99.1 dla platformy `x86_64-pc-windows-gnu`. Otwórz PowerShell w głównym katalogu repozytorium.

```powershell
cargo build --release --locked --bin bitrix
cargo run --release --locked --bin bitrix
```

Domyślna ścieżka do programu to `target/release/bitrix.exe`. Jeśli ścieżki są zbyt długie, przed kompilacją ustaw `CARGO_TARGET_DIR` na krótszą ścieżkę. Obie biblioteki znajdują się w repozytorium.

## Struktura projektu

| Pakiet Rust | Zadanie |
| --- | --- |
| [bitrix](../src/lib.rs) | Transfer plików, kontakty, obsługa plików, interfejs aplikacji i strona pobierania |
| [bitrix-ui](../crates/bitrix-ui/README.md) | Komponenty egui, motywy, czcionki, ikony i animacje |
| [bitrix-pace](../crates/bitrix-pace/README.md) | Kontrola przeciążenia w protokole QUIC dla biblioteki Quinn |

Dokumentacja w języku rosyjskim · [Poradnik i przykłady CLI](guide.ru.md) · [Architektura](../ARCHITECTURE.md) · [Rozwój i testy](../CONTRIBUTING.md) · [Prywatność i bezpieczeństwo](../SECURITY.md)

[GNU General Public License v3.0](../LICENSE)
