# GUI and tray (G5)

`vibebooster-gui.exe` (`crates/gui`). **Read-only**: it shows the scan, protection verdicts, the dry-run plan and the session state. It has no action buttons and links no write API.

## Tabs

| Tab | Shows |
|---|---|
| Overview | Physical memory, commit, file cache (marked as reusable), CPU busy, process access counts, protection counts, the GUI's own cost |
| Processes | All processes sorted by private bytes, with a name filter. "Protected" shows the reasons on hover |
| Plan (dry run) | Rules file state and what each rule would do or why it is skipped. Never applied |
| Session | Journal state (idle / active / recovery required) and lock |

## Behaviour

- Scans run on a worker thread every 5 s, **only while the window is visible**. Minimized or hidden: no scan, no rendering (ARCHITECTURE: no hidden rendering).
- No animation: a static "scanning…" label instead of a spinner, so the window does not repaint at frame rate.
- Closing the window ends the process and frees its memory.
- Tray (`Shell_NotifyIconW` on a message-only window, own thread, `src/tray.rs`): left click opens the window; right click gives *Open* / *Quit*. "Minimize to tray" (off by default) hides the window instead of minimizing it. The icon is removed on exit.
- Fonts: Windows' own Segoe UI / Consolas / Segoe UI Symbol are loaded at runtime. No font is bundled, so no font license ships.

## Technology and cost (maintainer decision)

egui 0.38 via eframe with the **glow (OpenGL)** backend, no default features.

Measured on the maintainer's notebook (Intel UHD + NVIDIA hybrid graphics, Windows 11 build 26300), window open on the Overview tab:

| Metric | PRD budget | Measured |
|---|---|---|
| Private bytes | — | 160–220 MiB |
| Private working set (process WS as reported by Windows) | 50 MiB | ~105–137 MiB |
| CPU, window open, idle (3 min, 10 s samples) | < 0.5 % | mean 0.26 % of one core, max 2 % (first sample) |
| CPU, minimized (2 × 30 s) | — | 0.05 % of one core |
| `vibebooster-gui.exe` size | — | ~4 MB |

CPU bug found and fixed while measuring: a near-zero `request_repaint_after` made egui repaint at frame rate for a moment (bursts up to 31 % of a core). Repaint requests now never go below 0.5 s.

The cost is the graphics drivers: OpenGL loads the user-mode drivers of **both** GPUs into the process (`nvoglv64`, `nvwgf2umx`, `nvgpucomp64`, `igc64`, …, >200 MiB of modules). This is outside VibeBooster's control and will differ on other hardware.

The maintainer was shown three options (native Win32 controls, estimated 5–10 MiB but not measured; egui + glow; egui + wgpu/DirectX, not measurable because the build exhausted the disk) and chose **egui + glow** (2026-12-03). The PRD budget is therefore **not met** on this machine; the number is published, not hidden. The CLI is unaffected (≈1 MiB private working set) and remains the lightweight path.

## Dependencies

eframe adds ~100 crates. Licenses Zlib, ISC and Unicode-3.0 were approved by the maintainer for this; older `windows-sys` / `windows-link` / `miniz_oxide` copies pulled by eframe are listed as `skip` in `deny.toml`. See THIRD_PARTY_NOTICES.md.

## Not done

- Screen readers: eframe's `accesskit` feature is off (it pulls the full `windows` crate). Keyboard navigation (Tab / Enter) works.
- Tray icon is the generic Windows application icon; no custom icon yet.
- The tray icon is not re-added if Explorer restarts (`TaskbarCreated`).
- No automated UI test; checked manually (window, tabs, tray click/menu, minimize to tray, quit).
