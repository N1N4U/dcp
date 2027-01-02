// DCP — Device Control Protocol (Tauri v2 Desktop Window + Advanced System Tray)
// Starts the headless daemon if not running, shows the Svelte 5 dashboard at :5555,
// and provides a rich right-click system tray menu.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;
use tauri::{
    menu::{Menu, MenuItem, PredefinedMenuItem, Submenu},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Manager,
};

const ADMIN_ADDR: &str = "127.0.0.1:5555";

fn daemon_is_running() -> bool {
    let Ok(addr) = ADMIN_ADDR.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn ensure_daemon_started() -> bool {
    if daemon_is_running() {
        return true;
    }

    let sibling = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.parent().map(|dir| {
                if cfg!(windows) {
                    dir.join("dcp.exe")
                } else {
                    dir.join("dcp")
                }
            })
        })
        .filter(|p| p.exists());

    let bin = sibling
        .map(|p| p.into_os_string())
        .unwrap_or_else(|| if cfg!(windows) { "dcp.exe".into() } else { "dcp".into() });

    // macOS updates download a DMG for manual installation. Don't block launch on it.
    #[cfg(not(target_os = "macos"))]
    {
        // Exit code 10 means installer was launched silently and will reopen dcp.exe.
        let mut upd = Command::new(&bin);
        upd.args(["update", "--auto-install"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            upd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        }
        if let Ok(status) = upd.status() {
            if status.code() == Some(10) {
                return false;
            }
        }
    }

    let mut cmd = Command::new(bin);
    cmd.arg("start")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0000_0008 | 0x0800_0000); // DETACHED_PROCESS | CREATE_NO_WINDOW
    }

    let _ = cmd.spawn();
    for _ in 0..20 {
        if daemon_is_running() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    true
}

fn fire_api_post(path: &str, json_body: &str) {
    let path = path.to_string();
    let body = json_body.to_string();
    std::thread::spawn(move || {
        use std::io::Write;
        if let Ok(mut stream) = TcpStream::connect(ADMIN_ADDR) {
            let req = format!(
                "POST {path} HTTP/1.1\r\nHost: {ADMIN_ADDR}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(req.as_bytes());
        }
    });
}

fn stop_daemon_processes() {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        for img in ["dcp.exe", "dcp-core.exe", "cloudflared.exe", "ngrok.exe"] {
            let _ = Command::new("taskkill")
                .args(["/F", "/IM", img])
                .creation_flags(0x0800_0000)
                .status();
        }
    }
    #[cfg(not(windows))]
    {
        let _ = Command::new("pkill").args(["-f", "dcp start"]).status();
    }
}

fn main() {
    if !ensure_daemon_started() {
        return;
    }

    tauri::Builder::default()
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                // Keep DCP and its system tray alive when closing the window.
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .setup(|app| {
            let open_item = MenuItem::with_id(app, "open", "Open DCP", true, None::<&str>)?;
            let browser_item = MenuItem::with_id(app, "browser", "Open in Browser (:5555)", true, None::<&str>)?;
            let restart_item = MenuItem::with_id(app, "restart", "Restart Tunnel", true, None::<&str>)?;

            let m_local = MenuItem::with_id(app, "mode_local", "Local / LAN", true, None::<&str>)?;
            let m_ngrok = MenuItem::with_id(app, "mode_ngrok", "ngrok", true, None::<&str>)?;
            let m_trycf = MenuItem::with_id(app, "mode_trycf", "trycloudflare", true, None::<&str>)?;
            let m_cf = MenuItem::with_id(app, "mode_cf", "Cloudflared (perm)", true, None::<&str>)?;
            let tunnel_sub = Submenu::with_items(
                app,
                "Switch Tunnel Mode",
                true,
                &[&m_local, &m_ngrok, &m_trycf, &m_cf],
            )?;

            let hide_item = MenuItem::with_id(app, "quit_ui", "Close UI (keep daemon)", true, None::<&str>)?;
            let stop_all = MenuItem::with_id(app, "stop_all", "Stop Daemon & Quit", true, None::<&str>)?;

            let sep1 = PredefinedMenuItem::separator(app)?;
            let sep2 = PredefinedMenuItem::separator(app)?;

            let menu = Menu::with_items(
                app,
                &[
                    &open_item,
                    &browser_item,
                    &sep1,
                    &tunnel_sub,
                    &restart_item,
                    &sep2,
                    &hide_item,
                    &stop_all,
                ],
            )?;

            TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("DCP — Device Control Protocol")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => {
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                    "browser" => {
                        #[cfg(target_os = "macos")]
                        let _ = Command::new("/usr/bin/open").arg("http://127.0.0.1:5555").spawn();
                        #[cfg(windows)]
                        let _ = Command::new("cmd").args(["/C", "start", "", "http://127.0.0.1:5555"]).spawn();
                    }
                    "restart" => fire_api_post("/api/tunnel/restart", "{}"),
                    "mode_local" => fire_api_post("/api/tunnel/configure", r#"{"mode":"local","restart":true}"#),
                    "mode_ngrok" => fire_api_post("/api/tunnel/configure", r#"{"mode":"ngrok","restart":true}"#),
                    "mode_trycf" => fire_api_post("/api/tunnel/configure", r#"{"mode":"cloudflare-quick","restart":true}"#),
                    "mode_cf" => fire_api_post("/api/tunnel/configure", r#"{"mode":"cloudflare-named","restart":true}"#),
                    "quit_ui" => app.exit(0),
                    "stop_all" => {
                        stop_daemon_processes();
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        if let Some(w) = tray.app_handle().get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                })
                .build(app)?;

            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error running DCP desktop window");
}
