//! VibeBooster window (egui). Read-only: shows the scan, protection verdicts,
//! the dry-run plan and the session state. Nothing here changes the system.
//!
//! Resource rules (ARCHITECTURE): scans run on a worker thread, only while the
//! window is visible; hidden to the tray it does no rendering and no scanning;
//! closing the window ends the process.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(windows)]
mod tray;

use eframe::egui;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::{Duration, Instant};
use vibebooster_core::{
    Access, Decision, Plan, ProtectionSet, SessionState, Skip, Snapshot, Status,
};

/// Rescan period while the window is visible.
const REFRESH: Duration = Duration::from_secs(5);
const CPU_SAMPLE: Duration = Duration::from_millis(500);

struct Data {
    snapshot: Snapshot,
    protection: ProtectionSet,
    plan: Plan,
    rules: Result<usize, String>,
    session: Option<Status>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Processes,
    Plan,
    Session,
}

struct App {
    data: Option<Data>,
    error: Option<String>,
    worker: Option<Receiver<Result<Data, String>>>,
    last_scan: Option<Instant>,
    tab: Tab,
    filter: String,
    #[cfg(windows)]
    tray: Option<(tray::Tray, Receiver<tray::TrayEvent>)>,
    to_tray_on_minimize: bool,
    hidden: bool,
}

fn data_dir() -> Option<PathBuf> {
    Some(PathBuf::from(std::env::var_os("LOCALAPPDATA")?).join("VibeBooster"))
}

#[cfg(windows)]
fn collect() -> Result<Data, String> {
    let mut snapshot =
        vibebooster_core::scan(&mut vibebooster_core::Win32Source::default(), CPU_SAMPLE)
            .map_err(|e| format!("scan failed: {e}"))?;
    let dir = data_dir();
    let rules = match &dir {
        Some(d) => vibebooster_core::load_rules(&d.join("rules.toml"), false),
        None => Ok(vec![]),
    };
    vibebooster_core::add_service_configs(&mut snapshot, rules.as_deref().unwrap_or(&[]));
    let protection = vibebooster_core::protect(&snapshot);
    let plan = vibebooster_core::plan(&snapshot, &protection, rules.as_deref().unwrap_or(&[]));
    let session = dir
        .as_deref()
        .and_then(|d| vibebooster_core::status(d).ok());
    Ok(Data {
        session,
        rules: rules.map(|r| r.len()),
        snapshot,
        protection,
        plan,
    })
}

#[cfg(not(windows))]
fn collect() -> Result<Data, String> {
    Err("VibeBooster requires Windows.".into())
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        #[cfg(windows)]
        let tray = {
            let ctx = cc.egui_ctx.clone();
            tray::spawn(move || ctx.request_repaint())
        };
        Self {
            data: None,
            error: None,
            worker: None,
            last_scan: None,
            tab: Tab::Overview,
            filter: String::new(),
            #[cfg(windows)]
            tray,
            to_tray_on_minimize: false,
            hidden: false,
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.worker.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(collect());
            ctx.request_repaint();
        });
        self.worker = Some(rx);
        self.last_scan = Some(Instant::now());
    }

    fn poll_scan(&mut self) {
        let Some(rx) = &self.worker else { return };
        match rx.try_recv() {
            Ok(Ok(d)) => {
                self.data = Some(d);
                self.error = None;
                self.worker = None;
            }
            Ok(Err(e)) => {
                self.error = Some(e);
                self.worker = None;
            }
            Err(TryRecvError::Disconnected) => {
                self.error = Some("scan thread stopped unexpectedly".into());
                self.worker = None;
            }
            Err(TryRecvError::Empty) => {}
        }
    }

    fn has_tray(&self) -> bool {
        #[cfg(windows)]
        return self.tray.is_some();
        #[cfg(not(windows))]
        false
    }
}

impl eframe::App for App {
    /// Runs every frame and also while hidden (when the tray wakes us).
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        #[cfg(windows)]
        if let Some((_, rx)) = &self.tray {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    tray::TrayEvent::Show => {
                        self.hidden = false;
                        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    tray::TrayEvent::Quit => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                }
            }
        }
        let minimized = ctx.input(|i| i.viewport().minimized) == Some(true);
        if minimized && self.to_tray_on_minimize && self.has_tray() && !self.hidden {
            self.hidden = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        self.poll_scan();
        let visible = !self.hidden && !minimized;
        if visible && self.last_scan.is_none_or(|t| t.elapsed() >= REFRESH) {
            self.start_scan(ctx);
        }
        // Wake only for the next scan; scan results wake us themselves.
        if visible && let Some(t) = self.last_scan {
            // Never below 0.5 s: a near-zero request repaints at frame rate.
            ctx.request_repaint_after(
                REFRESH
                    .saturating_sub(t.elapsed())
                    .max(Duration::from_millis(500)),
            );
        }
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::Panel::top("top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading("VibeBooster");
                ui.label("pre-release · read-only: nothing is changed");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.start_scan(ui.ctx());
                    }
                    // Static text, not a spinner: an animation repaints at full
                    // frame rate for the whole scan.
                    if self.worker.is_some() {
                        ui.weak("scanning…");
                    }
                    if self.has_tray() {
                        ui.checkbox(&mut self.to_tray_on_minimize, "Minimize to tray");
                    }
                });
            });
            ui.horizontal(|ui| {
                for (t, name) in [
                    (Tab::Overview, "Overview"),
                    (Tab::Processes, "Processes"),
                    (Tab::Plan, "Plan (dry run)"),
                    (Tab::Session, "Session"),
                ] {
                    ui.selectable_value(&mut self.tab, t, name);
                }
            });
        });
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(e) = &self.error {
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            let Some(d) = &self.data else {
                ui.label("Scanning…");
                return;
            };
            match self.tab {
                Tab::Overview => overview(ui, d),
                Tab::Processes => processes(ui, d, &mut self.filter),
                Tab::Plan => plan(ui, d),
                Tab::Session => session(ui, d),
            }
        });
    }
}

fn bytes(v: Option<u64>) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    match v {
        None => "?".into(),
        Some(b) if b as f64 >= 1024.0 * MIB => format!("{:.1} GiB", b as f64 / (1024.0 * MIB)),
        Some(b) => format!("{:.1} MiB", b as f64 / MIB),
    }
}

fn row(ui: &mut egui::Ui, k: &str, v: impl Into<egui::WidgetText>) {
    ui.label(k);
    ui.label(v);
    ui.end_row();
}

fn overview(ui: &mut egui::Ui, d: &Data) {
    let s = &d.snapshot;
    let m = &s.memory;
    let count = |a: Access| s.processes.iter().filter(|p| p.access == a).count();
    let protected = d
        .protection
        .verdicts
        .iter()
        .filter(|v| v.is_protected())
        .count();
    egui::Grid::new("overview")
        .num_columns(2)
        .spacing([24.0, 6.0])
        .show(ui, |ui| {
            row(
                ui,
                "Physical memory",
                format!(
                    "{} available of {}",
                    bytes(m.available_physical_bytes),
                    bytes(m.total_physical_bytes)
                ),
            );
            row(
                ui,
                "Commit",
                format!(
                    "{} of limit {}",
                    bytes(m.commit_total_bytes),
                    bytes(m.commit_limit_bytes)
                ),
            );
            row(
                ui,
                "File cache",
                format!(
                    "{} (reusable, not memory pressure)",
                    bytes(m.system_cache_bytes)
                ),
            );
            row(
                ui,
                "CPU busy",
                s.cpu
                    .busy_percent
                    .map_or("?".into(), |p| format!("{p:.1} %")),
            );
            row(
                ui,
                "Processes",
                format!(
                    "{} total: {} readable, {} access denied",
                    s.processes.len(),
                    count(Access::Ok),
                    count(Access::Denied)
                ),
            );
            row(
                ui,
                "Protection",
                format!(
                    "{protected} protected, {} not protected",
                    d.protection.verdicts.len() - protected
                ),
            );
            row(
                ui,
                "Scanner cost",
                format!(
                    "private {}, private WS {}",
                    bytes(s.scanner_cost.private_bytes),
                    bytes(s.scanner_cost.private_working_set_bytes)
                ),
            );
        });
    ui.add_space(8.0);
    ui.weak("'?' = unknown (not readable). Values refresh every 5 s while this window is visible.");
}

fn processes(ui: &mut egui::Ui, d: &Data, filter: &mut String) {
    ui.horizontal(|ui| {
        ui.label("Filter:");
        ui.text_edit_singleline(filter);
    });
    let f = filter.to_ascii_lowercase();
    let mut rows: Vec<_> = d
        .snapshot
        .processes
        .iter()
        .zip(&d.protection.verdicts)
        .filter(|(p, _)| f.is_empty() || p.name.to_ascii_lowercase().contains(&f))
        .collect();
    rows.sort_by_key(|(p, _)| std::cmp::Reverse(p.details.private_bytes));
    egui::ScrollArea::vertical().show(ui, |ui| {
        egui::Grid::new("procs")
            .striped(true)
            .num_columns(6)
            .show(ui, |ui| {
                for h in [
                    "PID",
                    "Name",
                    "Private",
                    "Private WS",
                    "Priority",
                    "Protected",
                ] {
                    ui.strong(h);
                }
                ui.end_row();
                for (p, v) in rows {
                    ui.label(p.pid.to_string());
                    ui.label(&p.name);
                    ui.label(bytes(p.details.private_bytes));
                    ui.label(bytes(p.details.private_working_set_bytes));
                    ui.label(p.details.priority.map_or("?", |p| p.as_str()));
                    let why: Vec<&str> = v.reasons.iter().map(|r| r.label()).collect();
                    if why.is_empty() {
                        ui.label("no");
                    } else {
                        ui.label("yes").on_hover_text(why.join(", "));
                    }
                    ui.end_row();
                }
            });
    });
}

fn plan(ui: &mut egui::Ui, d: &Data) {
    match &d.rules {
        Ok(0) => ui.label(
            r"No rules. Copy rules/example.toml to %LOCALAPPDATA%\VibeBooster\rules.toml to start.",
        ),
        Ok(n) => ui.label(format!("{n} rule(s) loaded.")),
        Err(e) => ui.colored_label(ui.visuals().error_fg_color, format!("Rules error: {e}")),
    };
    ui.weak("Dry run: this build never applies a plan.");
    ui.separator();
    egui::ScrollArea::vertical().show(ui, |ui| {
        for it in &d.plan.items {
            let target = it
                .target
                .as_ref()
                .map_or(String::new(), |t| format!(" · PID {} {}", t.pid, t.name));
            let what = match &it.decision {
                Decision::Propose { from, to } => format!(
                    "would apply {}: {} → {}",
                    it.action.as_str(),
                    from.as_str(),
                    to.as_str()
                ),
                Decision::Skip(Skip::Protected(rs)) => format!(
                    "skipped: protected ({})",
                    rs.iter().map(|r| r.label()).collect::<Vec<_>>().join(", ")
                ),
                Decision::Skip(s) => format!("skipped: {}", s.label()),
            };
            ui.label(format!("[{}]{target}: {what}", it.rule_id));
        }
        if d.plan.items.is_empty() {
            ui.label("Nothing to show.");
        }
    });
}

fn session(ui: &mut egui::Ui, d: &Data) {
    let Some(s) = &d.session else {
        ui.label("Session state unknown (data directory not readable).");
        return;
    };
    let state = match s.state {
        SessionState::Idle => "idle: nothing to restore",
        SessionState::Active => "active: changes applied by a developer build",
        SessionState::RecoveryRequired => {
            "recovery required: run `vibebooster status` in a terminal"
        }
    };
    egui::Grid::new("session")
        .num_columns(2)
        .spacing([24.0, 6.0])
        .show(ui, |ui| {
            row(ui, "State", state);
            row(
                ui,
                "Lock",
                if s.lock_held {
                    "held by another VibeBooster process"
                } else {
                    "free"
                },
            );
            if let Some(p) = &s.problem {
                row(ui, "Problem", p.as_str());
            }
        });
}

/// Uses the fonts Windows already has, so none are bundled in the binary.
fn install_fonts(ctx: &egui::Context) {
    let fonts_dir =
        PathBuf::from(std::env::var_os("WINDIR").unwrap_or_else(|| r"C:\Windows".into()))
            .join("Fonts");
    let load = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| std::fs::read(fonts_dir.join(n)).ok())
    };
    let mut defs = egui::FontDefinitions::empty();
    for (family, files) in [
        (
            egui::FontFamily::Proportional,
            &["segoeui.ttf", "arial.ttf"][..],
        ),
        (
            egui::FontFamily::Monospace,
            &["consola.ttf", "cour.ttf"][..],
        ),
    ] {
        if let Some(bytes) = load(files) {
            let name = format!("{family:?}");
            defs.font_data.insert(
                name.clone(),
                std::sync::Arc::new(egui::FontData::from_owned(bytes)),
            );
            defs.families.entry(family).or_default().push(name);
        }
    }
    // Symbols (arrows, ellipsis) fall back to Segoe UI Symbol when present.
    if let Some(bytes) = load(&["seguisym.ttf"]) {
        defs.font_data.insert(
            "symbols".into(),
            std::sync::Arc::new(egui::FontData::from_owned(bytes)),
        );
        for fam in defs.families.values_mut() {
            fam.push("symbols".into());
        }
    }
    ctx.set_fonts(defs);
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("VibeBooster")
            .with_inner_size([900.0, 600.0])
            .with_min_inner_size([520.0, 360.0]),
        ..Default::default()
    };
    eframe::run_native(
        "VibeBooster",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc)))),
    )
}
