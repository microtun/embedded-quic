//! Generate the shared benchmark settings with board-specific RAM defaults.

use std::{env, fmt::Write as _, fs, path::PathBuf};

use embedded_quic_perf_build_settings::{Defaults, generate, hex, var};

fn main() {
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    // Earlier versions of this crate wrote their own memory.x here. A stale
    // copy would shadow embassy-stm32's, since this directory is searched
    // first.
    let _ = fs::remove_file(out.join("memory.x"));

    // The memory map is embassy-stm32's (`memory-x`): FLASH plus 512 KiB of
    // AXI SRAM, with the stack in whatever RAM .data and .bss leave free.
    // Fail the link, not the board, if that is too little: the server
    // handshake needs about 62 KiB of stack at worst.
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("none") {
        fs::write(
            out.join("stack-room.x"),
            "ASSERT(_stack_start - _stack_end >= 80K, \"less than 80 KiB of RAM left for the \
             stack: lower EQP_WINDOW, EQP_MAX_STREAMS, EQP_PACKETS, EQP_DATAGRAM_BUFFER, EQP_UDP_RX or EQP_UDP_TX\");\n",
        )
        .unwrap();
        println!("cargo:rustc-link-search={}", out.display());
        println!("cargo:rustc-link-arg-bins=-Tstack-room.x");
    }
    println!("cargo:rerun-if-changed=build.rs");

    // Near the practical static RAM budget, keeping the stack guard above.
    let mut s = generate(&Defaults {
        board: "stm32",
        window: 44 * 1024,
        packets: 80,
        udp_rx: 32,
        udp_tx: 12,
        // 480 MHz needs revision V; revision Y parts top out at 400 MHz.
        cpu_mhz: 480,
        cpu_choices: &[400, 480],
    });

    let mac = var("EQP_MAC").map_or("None".into(), |v| {
        format!("Some({:?})", hex::<6>("stm32", "EQP_MAC", &v))
    });
    writeln!(s, "pub const MAC: Option<[u8; 6]> = {mac};").unwrap();

    fs::write(out.join("settings.rs"), s).unwrap();
}
