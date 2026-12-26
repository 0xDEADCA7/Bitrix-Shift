fn main() {
    println!("cargo:rerun-if-changed=assets/bitrix.ico");
    if std::env::var("CARGO_CFG_WINDOWS").is_ok() {
        let mut r = winresource::WindowsResource::new();
        r.set_icon("assets/bitrix.ico")
            .set("ProductName", "Bitrix")
            .set("FileDescription", "Bitrix");
        r.compile().expect("не удалось встроить значок");
    }
}
