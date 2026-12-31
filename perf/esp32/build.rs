//! Generate the shared benchmark settings with board-specific RAM defaults.

use std::{env, fmt::Write as _, fs, path::PathBuf};

use embedded_quic_perf_build_settings::{Defaults, fail, generate, number};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    println!("cargo:rerun-if-changed=build.rs");
    // esp-hal gives the main thread whatever RAM remains after static
    // allocations. Keep a generous floor for the PQ handshake and RTOS
    // interrupt frames; this is a link-time reservation, not a measured peak.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        fs::write(
            out.join("stack-room.x"),
            "ASSERT(_stack_start_cpu0 - _stack_end_cpu0 >= 96K, \"less than 96 KiB of RAM left for the stack: lower EQP_WINDOW, EQP_MAX_STREAMS, EQP_PACKETS, EQP_DATAGRAM_BUFFER, EQP_UDP_RX, EQP_UDP_TX or EQP_WIFI_HEAP_KIB\");\n",
        )
        .unwrap();
        fs::write(out.join("rwtext_hook.x"), "*(.text.*StreamCipherCoreWrapper*chacha*)\n*(.text.*poly1305*)\n").unwrap();
        println!("cargo:rustc-link-search={}", out.display());
        println!("cargo:rustc-link-arg-bins=-Tstack-room.x");
    }

    // Keep the transport defaults; the heap reservation scales with them.
    let mut s = generate(&Defaults {
        board: "esp32",
        window: 12 * 1024,
        packets: 40,
        udp_rx: 8,
        udp_tx: 4,
        cpu_mhz: 160,
        cpu_choices: &[80, 160],
    });

    // The existing 64 KiB reclaimed heap is fixed. This setting is the
    // ordinary-RAM headroom in addition to the capacity-dependent QUIC
    // heap reservation. All regions are shared by Wi-Fi and QUIC.
    let heap_kib: usize = number("esp32", "EQP_WIFI_HEAP_KIB", 24, |n| (16..=64).contains(n));
    writeln!(s, "pub const WIFI_HEAP_SIZE: usize = {};", heap_kib * 1024).unwrap();

    // Wi-Fi settings are specific to the ESP32-C3.
    println!("cargo:rerun-if-env-changed=EQP_AP_SSID");
    let ssid = env::var("EQP_AP_SSID").unwrap_or_else(|_| "embedded-quic-perf".into());
    if ssid.is_empty() || ssid.len() > 32 || ssid.contains('\0') {
        fail("esp32", "EQP_AP_SSID must be 1..=32 bytes and contain no NUL");
    }
    let channel: u8 = number("esp32", "EQP_AP_CHANNEL", 6, |n| (1..=11).contains(n));
    writeln!(s, "pub const AP_SSID: &str = {ssid:?};").unwrap();
    writeln!(s, "pub const AP_CHANNEL: u8 = {channel};").unwrap();

    fs::write(out.join("settings.rs"), s).unwrap();
}
