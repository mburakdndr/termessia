mod app;
mod dashboard_ui;
mod host_ui;
mod icons;
mod palette_ui;
mod port_forward_ui;
mod session;
mod sftp_ui;
mod snippets_ui;
mod terminal_view;
mod theme;
mod transfer_ui;
mod vault_ui;

use app::TermessiaApp;
use eframe::egui;

fn main() -> eframe::Result<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("termessia-async")
        .build()
        .expect("failed to initialize Tokio async runtime");

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Termessia")
        .with_inner_size([1240.0, 780.0])
        .with_min_inner_size([780.0, 500.0]);

    if let Some(icon) = theme::app_window_icon() {
        viewport = viewport.with_icon(icon);
    }

    // Seamless unified dark titlebar on macOS (traffic lights integrated cleanly into top bar).
    #[cfg(target_os = "macos")]
    {
        viewport = viewport
            .with_fullsize_content_view(true)
            .with_titlebar_shown(false)
            .with_title_shown(false);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "Termessia",
        options,
        Box::new(move |cc| Ok(Box::new(TermessiaApp::new(cc, rt)))),
    )
}
