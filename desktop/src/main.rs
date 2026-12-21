// DCP — Device Control Protocol (Tauri v2 Desktop Window)
// Thin UI launcher: starts the headless `dcp` daemon if not already running,
// opens the exact Svelte 5 Hex/VS Code dashboard at http://127.0.0.1:5555,
// and exits WebView2 completely when closed so idle RAM stays near zero.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::{SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::time::Duration;

const ADMIN_ADDR: &str = "127.0.0.1:5555";

fn daemon_is_running() -> bool {
    let Ok(addr) = ADMIN_ADDR.parse::<SocketAddr>() else {
        return false;
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(250)).is_ok()
}

fn ensure_daemon_started() {
    if daemon_is_running() {
        return;
    }

    // Look for `dcp.exe` / `dcp` right beside this launcher first, then on PATH.
    let sibling = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|dir| {
            if cfg!(windows) {
                dir.join("dcp.exe")
            } else {
                dir.join("dcp")
            }
        }))
        .filter(|p| p.exists());

    let bin = sibling
        .map(|p| p.into_os_string())
        .unwrap_or_else(|| if cfg!(windows) { "dcp.exe".into() } else { "dcp".into() });

    let mut cmd = Command::new(bin);
    cmd.arg("start")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NO_WINDOW so closing Tauri never kills `dcp`
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    let _ = cmd.spawn();

    // Give the daemon a brief moment to bind :5555 before WebView opens.
    for _ in 0..20 {
        if daemon_is_running() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

fn main() {
    ensure_daemon_started();
    tauri::Builder::default()
        .run(tauri::generate_context!())
        .expect("error running DCP desktop window");
}
