//! Gain benchmark for the actions (PRD F12), synthetic CPU contention.
//!
//! Only processes this program starts are touched: it re-runs itself as a
//! "hog" (one busy thread per logical CPU), then times a fixed amount of
//! foreground work (also one thread per logical CPU) in four phases:
//!
//! - idle: no hog (ceiling);
//! - baseline: hog at normal priority;
//! - active: the action applied to the hog through the real journal + actuator
//!   (`lower_priority`: below normal; `eco`: EcoQoS);
//! - restored: hog back to its original setting through `restore`.
//!
//! The journal lives in a temp dir, never in the user's data dir.
//! Run: `cargo run --release -p vibebooster-core --example priority_bench [reps] [lower_priority|eco]`

#[cfg(not(windows))]
fn main() {
    eprintln!("priority_bench requires Windows.");
}

#[cfg(windows)]
fn main() {
    win::main();
}

#[cfg(windows)]
mod win {
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};
    use vibebooster_core::{
        Action, Actuator, Decision, EntryState, FileStore, PlanItem, Priority, Source, Target,
        Win32Actuator, Win32Source, apply, restore,
    };

    /// Busy-loop iterations per foreground thread. Fixed, so phases compare.
    const WORK: u64 = 400_000_000;

    fn spin(iters: u64) -> u64 {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..iters {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
        }
        x
    }

    fn cpus() -> usize {
        std::thread::available_parallelism().map_or(1, |n| n.get())
    }

    /// Seconds to run `WORK` on every logical CPU in parallel.
    fn foreground() -> f64 {
        let t = Instant::now();
        let hs: Vec<_> = (0..cpus())
            .map(|_| std::thread::spawn(|| std::hint::black_box(spin(WORK))))
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        t.elapsed().as_secs_f64()
    }

    fn hog(secs: u64) {
        let end = Instant::now() + Duration::from_secs(secs);
        let hs: Vec<_> = (0..cpus())
            .map(|_| {
                std::thread::spawn(move || {
                    while Instant::now() < end {
                        std::hint::black_box(spin(1_000_000));
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
    }

    struct Hog(Child);
    impl Drop for Hog {
        fn drop(&mut self) {
            // Our own child only.
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn spawn_hog() -> (Hog, Target) {
        use std::os::windows::process::CommandExt;
        const NORMAL_PRIORITY_CLASS: u32 = 0x20;
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--hog", "600"])
            .creation_flags(NORMAL_PRIORITY_CLASS)
            .stdout(Stdio::null())
            .spawn()
            .expect("spawn hog");
        let pid = child.id();
        let child = Hog(child);
        let d = Win32Source::default().probe(pid).expect("probe hog");
        let path = d.path.expect("hog path");
        let t = Target {
            pid,
            created_filetime: d.created_filetime.expect("hog creation time"),
            name: path.rsplit('\\').next().unwrap().to_string(),
            path,
        };
        (child, t)
    }

    fn median(v: &mut [f64]) -> f64 {
        v.sort_by(|a, b| a.total_cmp(b));
        v[v.len() / 2]
    }

    pub fn main() {
        let args: Vec<String> = std::env::args().collect();
        if args.get(1).map(String::as_str) == Some("--hog") {
            hog(args.get(2).and_then(|s| s.parse().ok()).unwrap_or(60));
            return;
        }
        let reps: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(5);
        let action = args
            .get(2)
            .map_or(Some(Action::LowerPriority), |a| Action::parse(a))
            .expect("action: lower_priority or eco");
        let (from, to) = action.transition();

        let me = Win32Source::default()
            .probe(std::process::id())
            .expect("probe self");
        if me.priority != Some(Priority::Normal) {
            eprintln!(
                "bench must run at normal priority (now {:?}); aborting.",
                me.priority
            );
            std::process::exit(2);
        }
        let dir = std::env::temp_dir().join(format!("vb-bench-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut act = Win32Actuator::default();

        println!(
            "action: {}, logical CPUs: {}, reps: {reps}, work/thread: {WORK}",
            action.as_str(),
            cpus()
        );
        println!("rep  idle_s  baseline_s  active_s  restored_s");
        let mut cols: [Vec<f64>; 4] = Default::default();
        for rep in 1..=reps {
            let idle = foreground();
            let (_hog, t) = spawn_hog();
            std::thread::sleep(Duration::from_millis(500));
            let baseline = foreground();

            let item = PlanItem {
                rule_id: "bench".into(),
                rule_reason: "bench".into(),
                action,
                target: Some(t.clone()),
                decision: Decision::Propose { from, to },
            };
            let mut store = FileStore::new(&dir);
            let j = apply(&[&item], &mut store, &mut act).expect("apply");
            assert_eq!(j.entries[0].state, EntryState::Applied);
            let active = foreground();

            assert!(restore(&mut store, &mut act).expect("restore").closed);
            assert_eq!(act.read(&t, action), Ok(from));
            let restored = foreground();

            println!("{rep:>3}  {idle:>6.2}  {baseline:>10.2}  {active:>8.2}  {restored:>10.2}");
            for (c, v) in cols.iter_mut().zip([idle, baseline, active, restored]) {
                c.push(v);
            }
        }
        let m: Vec<f64> = cols.iter_mut().map(|c| median(c)).collect();
        println!(
            "med  {:>6.2}  {:>10.2}  {:>8.2}  {:>10.2}",
            m[0], m[1], m[2], m[3]
        );
        println!(
            "foreground time, active vs baseline: {:+.0}%",
            (m[2] / m[1] - 1.0) * 100.0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
