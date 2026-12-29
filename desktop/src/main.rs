use tauri::{WebviewUrl, WebviewWindowBuilder};
const HOME: &str = "https://localhost:8443/endpoints";

fn trusted(url: &tauri::Url) -> bool {
    url.scheme() == "https" && url.host_str() == Some("localhost")
        && url.port() == Some(8443) && url.username().is_empty() && url.password().is_none()
}

fn main() {
    tauri::Builder::default()
        .setup(|app| {
            WebviewWindowBuilder::new(app, "console", WebviewUrl::External(HOME.parse()?))
                .title("Hauzral CyberShield · Agent management")
                .inner_size(1280.0, 860.0)
                .on_navigation(trusted)
                .on_new_window(|_, _| tauri::webview::NewWindowResponse::Deny)
                .disable_drag_drop_handler()
                .build()?;
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Console startup failed");
}

#[test]
fn only_local_tls() {
    assert!(trusted(&HOME.parse().unwrap()));
    for other in ["https://localhost.example:8443", "http://localhost:8443",
                  "https://localhost:4443", "https://user@localhost:8443"] {
        assert!(!trusted(&other.parse().unwrap()));
    }
}
