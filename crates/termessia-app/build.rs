fn main() {
    #[cfg(windows)]
    {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/icons/termessia.ico");
        res.set("ProductName", "Termessia");
        res.set(
            "FileDescription",
            "Termessia — Native Rust SSH & SFTP Client",
        );
        res.set("CompanyName", "M. Burak Dündar");
        res.set(
            "LegalCopyright",
            "Copyright (c) 2026 M. Burak Dündar (hello@burakdundar.com.tr)",
        );
        if let Err(err) = res.compile() {
            println!("cargo:warning=failed to embed Windows icon/resources: {err}");
        }
    }
}
