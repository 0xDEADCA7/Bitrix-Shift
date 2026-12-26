# bitrix-ui

Native egui 0.38 components from Bitrix. The crate provides the dark palette, Geist typography, vector icons, buttons, focus rings, switches, segmented controls, PIN cells, QR codes and transfer states. No web runtime is required.

## Use in a Rust app

Add the local dependency with `cargo add --path ../bitrix-ui` and use egui 0.38. Call `bitrix_ui::fonts(ctx)` once at startup. This installs the default font set with Geist first.

```rust
use bitrix_ui::{button, rect, Kind};

fn toolbar(ui: &egui::Ui) -> bool {
    button(ui, rect(24.0, 60.0, 240.0, 56.0), "Continue", Kind::Main)
}
```

Coordinates are absolute egui points. Use a unique label per button within a UI scope. The full-screen helpers use the original 440 × 692 layout. Use the individual widgets for other sizes. Pass translated labels from the host application.

Run `cargo test --locked` to check layout, icon generation and QR encoding.
