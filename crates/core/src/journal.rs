//! Session journal and rollback (VIB-7).
//!
//! Write-ahead rule: an entry is persisted as `pending` **before** its action
//! runs, and its outcome is persisted right after. After a crash, `pending`
//! entries are resolved by inspecting the real state, never by assuming success.
//! Restore runs in reverse order, never overwrites a change made by someone
//! else (`conflict`) and is idempotent.
//!
//! This module has no Windows calls. Effects go through [`Actuator`]: test mocks
//! and the experimental `Win32Actuator` (VIB-13; not for release until the
//! VIB-8 independent review and VM crash tests are done).

use crate::{Action, Decision, PlanItem, Priority, Process, Setting, Snapshot, Target};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// v2 adds the `eco` action; v1 journals (priority only) are still read.
pub const JOURNAL_VERSION: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryState {
    /// Intent recorded; action may or may not have happened.
    Pending,
    /// Changed by us; must be restored.
    Applied,
    Restored,
    /// State differed from what we expected; left untouched.
    Conflict,
    /// Action was not applied (error before any change).
    Failed,
    /// The target process no longer exists; nothing to restore.
    TargetExited,
}

impl EntryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Restored => "restored",
            Self::Conflict => "conflict",
            Self::Failed => "failed",
            Self::TargetExited => "target_exited",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Self::Pending,
            Self::Applied,
            Self::Restored,
            Self::Conflict,
            Self::Failed,
            Self::TargetExited,
        ]
        .into_iter()
        .find(|x| x.as_str() == s)
    }

    /// Still needs work from restore/recovery.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Pending | Self::Applied)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub seq: u32,
    pub rule_id: String,
    pub action: Action,
    pub target: Target,
    pub before: Setting,
    pub expected: Setting,
    pub state: EntryState,
    pub updated_at_unix_ms: u64,
    /// Sanitized: fixed text plus a Win32 code, never paths or user data.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Journal {
    pub version: u64,
    pub session_id: String,
    pub started_at_unix_ms: u64,
    pub entries: Vec<Entry>,
}

impl Journal {
    /// The per-user file journal holds only process actions; the machine
    /// journal only services (VIB-8b). Refuses anything else as corrupt.
    pub fn only_kind(&self, process: bool) -> Result<(), JournalError> {
        match self
            .entries
            .iter()
            .all(|e| e.action.is_process_action() == process)
        {
            true => Ok(()),
            false => Err(JournalError::Corrupt(
                "entry of the wrong kind for this journal".into(),
            )),
        }
    }

    pub fn is_open(&self) -> bool {
        self.entries.iter().any(|e| e.state.is_open())
    }

    /// Threat model T9. Windows gives a child of an IDLE / BELOW_NORMAL process
    /// that class, and restore only knows the targets it lowered. Lists running
    /// descendants of this session's targets, started after the session began
    /// (or with unknown start), that still run below normal. Report only: they
    /// may have been lowered on purpose, so nothing here changes them.
    ///
    /// Targets that already exited still count: their PID and creation time are
    /// in the journal. A child is skipped when a newer process now holds that PID
    /// and was already running when the child started (PID reuse: it is the
    /// real parent). Descendants of an exited *child* are not found (its identity
    /// was never recorded).
    pub fn inherited_low_priority<'s>(&self, s: &'s Snapshot) -> Vec<&'s Process> {
        const UNIX_EPOCH_FILETIME: u64 = 116_444_736_000_000_000;
        // Saturating: the journal is untrusted input (T5).
        let start = self
            .started_at_unix_ms
            .saturating_mul(10_000)
            .saturating_add(UNIX_EPOCH_FILETIME);
        // Parents as (pid, creation time), so exited targets can be seeds too.
        let mut frontier: Vec<(u32, Option<u64>)> = self
            .entries
            .iter()
            .filter(|e| e.action == Action::LowerPriority)
            .map(|e| (e.target.pid, Some(e.target.created_filetime)))
            .collect();
        let mut seen: HashSet<(u32, Option<u64>)> = frontier.iter().copied().collect();
        let reused_by_parent_of = |pid: u32, created: Option<u64>, c: &Process| {
            s.processes.iter().any(|q| {
                q.pid == pid
                    && q.details.created_filetime != created
                    && matches!((q.details.created_filetime, c.details.created_filetime),
                        (Some(q), Some(c)) if q <= c)
            })
        };
        let mut out = Vec::new();
        while let Some((pid, created)) = frontier.pop() {
            for c in &s.processes {
                let born_after = match (created, c.details.created_filetime) {
                    (Some(p), Some(c)) => p <= c,
                    _ => true,
                };
                if c.parent_pid != pid
                    || c.pid == pid
                    || !born_after
                    || reused_by_parent_of(pid, created, c)
                    || !seen.insert((c.pid, c.details.created_filetime))
                {
                    continue;
                }
                frontier.push((c.pid, c.details.created_filetime));
                let low = matches!(
                    c.details.priority,
                    Some(Priority::BelowNormal | Priority::Idle)
                );
                if low && c.details.created_filetime.is_none_or(|t| t >= start) {
                    out.push(c);
                }
            }
        }
        out.sort_by_key(|p| p.pid);
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    Io(String),
    /// Unreadable or invalid journal. Never auto-deleted: needs a human decision.
    Corrupt(String),
    UnsupportedVersion(u64),
    /// A session is already recorded; restore it before starting another.
    SessionActive,
    /// Another VibeBooster process holds the session lock.
    Locked,
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "journal I/O error: {e}"),
            Self::Corrupt(e) => write!(f, "journal is corrupt: {e}"),
            Self::UnsupportedVersion(v) => write!(f, "journal version {v} is not supported"),
            Self::SessionActive => write!(f, "a session is already active; restore it first"),
            Self::Locked => write!(f, "another VibeBooster process is running a session"),
        }
    }
}

impl std::error::Error for JournalError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActError {
    /// No process with this PID + creation time.
    Gone,
    Denied,
    /// The current priority was not the one the caller expected; nothing written.
    Changed,
    Other(u32),
}

impl ActError {
    fn describe(self, what: &str) -> String {
        match self {
            Self::Gone => format!("{what}: target exited"),
            Self::Denied => format!("{what}: access denied"),
            Self::Changed => format!("{what}: changed by someone else; left as is"),
            Self::Other(c) => format!("{what} failed (Win32 error {c})"),
        }
    }
}

/// The only way this module touches a process. Implementations must verify the
/// whole identity (PID, creation time and path) on the same handle they read or
/// write through, and return `Gone` on any mismatch.
pub trait Actuator {
    /// Reads the setting `action` works on (priority class or QoS).
    fn read(&mut self, target: &Target, action: Action) -> Result<Setting, ActError>;
    /// Sets `to` only if the setting is still `from` (checked on the same
    /// handle as the write), otherwise `Changed`. `from` and `to` are the same kind.
    fn write(&mut self, target: &Target, from: Setting, to: Setting) -> Result<(), ActError>;
    /// Called before recovery reads a `pending` entry: an actuator whose
    /// changes can complete after the request (a service that keeps reporting
    /// `running` for a while after accepting a stop) waits here until the state
    /// is stable. Process settings change synchronously: nothing to wait for.
    fn settle(&mut self, _target: &Target, _action: Action) {}
}

/// Durable journal storage. `save` must be atomic: after a crash, `load`
/// returns either the previous or the new journal, never a mix.
pub trait Store {
    fn load(&mut self) -> Result<Option<Journal>, JournalError>;
    fn save(&mut self, j: &Journal) -> Result<(), JournalError>;
    /// Removes the journal once the session is fully closed.
    fn clear(&mut self) -> Result<(), JournalError>;
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

/// Applies proposals the caller has already consented to and revalidated.
/// Non-proposal items are ignored. Stops at the first storage error so no
/// action ever runs without a durable intent record.
pub fn apply<S: Store, A: Actuator>(
    items: &[&PlanItem],
    store: &mut S,
    act: &mut A,
) -> Result<Journal, JournalError> {
    if store.load()?.is_some() {
        return Err(JournalError::SessionActive);
    }
    let started = now_ms();
    let mut j = Journal {
        version: JOURNAL_VERSION,
        session_id: format!("{started:x}-{:x}", std::process::id()),
        started_at_unix_ms: started,
        entries: Vec::new(),
    };
    store.save(&j)?;

    for item in items {
        let (Decision::Propose { from, to }, Some(target)) = (&item.decision, &item.target) else {
            continue;
        };
        // Never write an entry that `journal_from_json` would reject (T5).
        // Which journal may hold which action is enforced by each Store (VIB-8b).
        if (*from, *to) != item.action.transition() {
            continue;
        }
        let i = j.entries.len();
        j.entries.push(Entry {
            seq: i as u32,
            rule_id: item.rule_id.clone(),
            action: item.action,
            target: target.clone(),
            before: *from,
            expected: *to,
            state: EntryState::Pending,
            updated_at_unix_ms: now_ms(),
            error: None,
        });
        store.save(&j)?; // intent is durable before the action

        let (state, error) = match act.read(target, item.action) {
            Err(ActError::Gone) => (EntryState::TargetExited, None),
            Err(e) => (EntryState::Failed, Some(e.describe("read"))),
            Ok(cur) if cur != *from => (EntryState::Conflict, Some("changed before apply".into())),
            Ok(_) => match act.write(target, *from, *to) {
                Ok(()) => (EntryState::Applied, None),
                Err(ActError::Gone) => (EntryState::TargetExited, None),
                Err(e @ ActError::Changed) => (EntryState::Conflict, Some(e.describe("apply"))),
                Err(e) => (EntryState::Failed, Some(e.describe("apply"))),
            },
        };
        set(&mut j.entries[i], state, error);
        store.save(&j)?;
    }
    if !j.is_open() {
        store.clear()?; // nothing changed on the system: no session to keep
    }
    Ok(j)
}

fn set(e: &mut Entry, state: EntryState, error: Option<String>) {
    e.state = state;
    e.error = error;
    e.updated_at_unix_ms = now_ms();
}

/// Resolves `pending` entries left by a crash by looking at the real state.
pub fn recover<S: Store, A: Actuator>(
    store: &mut S,
    act: &mut A,
) -> Result<Option<Journal>, JournalError> {
    let Some(mut j) = store.load()? else {
        return Ok(None);
    };
    for i in 0..j.entries.len() {
        let e = &j.entries[i];
        if e.state != EntryState::Pending {
            continue;
        }
        act.settle(&e.target, e.action);
        let (state, error) = match act.read(&e.target, e.action) {
            Err(ActError::Gone) => (EntryState::TargetExited, None),
            // Can't tell whether it was applied: keep pending, try again later.
            Err(err) => (EntryState::Pending, Some(err.describe("recover"))),
            Ok(p) if p == e.expected => (EntryState::Applied, None),
            Ok(p) if p == e.before => (EntryState::Failed, Some("not applied before crash".into())),
            Ok(_) => (EntryState::Conflict, Some("changed by someone else".into())),
        };
        set(&mut j.entries[i], state, error);
        store.save(&j)?;
    }
    Ok(Some(j))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreReport {
    /// `None` = there was no session.
    pub journal: Option<Journal>,
    /// True when nothing is left open and the journal was removed.
    pub closed: bool,
}

/// Recovers, then undoes applied entries in reverse order. Safe to repeat.
pub fn restore<S: Store, A: Actuator>(
    store: &mut S,
    act: &mut A,
) -> Result<RestoreReport, JournalError> {
    let Some(mut j) = recover(store, act)? else {
        return Ok(RestoreReport {
            journal: None,
            closed: true,
        });
    };
    for i in (0..j.entries.len()).rev() {
        let e = &j.entries[i];
        if e.state != EntryState::Applied {
            continue;
        }
        let (t, action, before, expected) = (e.target.clone(), e.action, e.before, e.expected);
        let (state, error) = match act.read(&t, action) {
            Err(ActError::Gone) => (EntryState::TargetExited, None),
            // Keep `applied` so a later restore retries.
            Err(err) => (EntryState::Applied, Some(err.describe("read"))),
            Ok(p) if p == before => (EntryState::Restored, None),
            Ok(p) if p != expected => (
                EntryState::Conflict,
                Some("changed by someone else; left as is".into()),
            ),
            Ok(_) => match act.write(&t, expected, before) {
                Ok(()) => (EntryState::Restored, None),
                Err(ActError::Gone) => (EntryState::TargetExited, None),
                Err(e @ ActError::Changed) => (EntryState::Conflict, Some(e.describe("restore"))),
                Err(err) => (EntryState::Applied, Some(err.describe("restore"))),
            },
        };
        set(&mut j.entries[i], state, error);
        store.save(&j)?;
    }
    let closed = !j.is_open();
    if closed {
        store.clear()?;
    }
    Ok(RestoreReport {
        journal: Some(j),
        closed,
    })
}

// ---------- serialization (strict) ----------

pub fn journal_to_json(j: &Journal) -> String {
    let entries: Vec<Value> = j
        .entries
        .iter()
        .map(|e| {
            json!({
                "seq": e.seq,
                "rule_id": e.rule_id,
                "action": e.action.as_str(),
                "pid": e.target.pid,
                // String: FILETIME exceeds 2^53.
                "created_filetime": e.target.created_filetime.to_string(),
                "name": e.target.name,
                "path": e.target.path,
                "before": e.before.as_str(),
                "expected": e.expected.as_str(),
                "state": e.state.as_str(),
                "updated_at_unix_ms": e.updated_at_unix_ms,
                "error": e.error,
            })
        })
        .collect();
    json!({
        "version": j.version,
        "session_id": j.session_id,
        "started_at_unix_ms": j.started_at_unix_ms,
        "entries": entries,
    })
    .to_string()
}

pub fn journal_from_json(s: &str) -> Result<Journal, JournalError> {
    let bad = |m: &str| JournalError::Corrupt(m.to_string());
    let v: Value = serde_json::from_str(s).map_err(|e| JournalError::Corrupt(e.to_string()))?;
    let o = v.as_object().ok_or_else(|| bad("not an object"))?;
    let version = u64_of(o, "version")?;
    if !(1..=JOURNAL_VERSION).contains(&version) {
        return Err(JournalError::UnsupportedVersion(version));
    }
    let entries = o
        .get("entries")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("missing entries"))?
        .iter()
        .map(|e| entry_from(e, version))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Journal {
        version,
        session_id: str_of(o, "session_id")?,
        started_at_unix_ms: u64_of(o, "started_at_unix_ms")?,
        entries,
    })
}

fn entry_from(v: &Value, version: u64) -> Result<Entry, JournalError> {
    let bad = |m: &str| JournalError::Corrupt(m.to_string());
    let o = v.as_object().ok_or_else(|| bad("entry is not an object"))?;
    let action = Action::parse(&str_of(o, "action")?).ok_or_else(|| bad("unknown action"))?;
    if version == 1 && action != Action::LowerPriority {
        return Err(bad("action not valid in a v1 journal"));
    }
    let error = match o.get("error") {
        Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => return Err(bad("invalid error field")),
    };
    // T5 / E2: the journal is same-user writable. Accept only the one transition
    // each action can write, so a tampered entry can never make restore set
    // anything else (priority: back to normal; eco: back to default).
    let (from, to) = action.transition();
    if str_of(o, "before")? != from.as_str() || str_of(o, "expected")? != to.as_str() {
        return Err(bad("entry is not the action's only transition"));
    }
    let path = str_of(o, "path")?;
    if !is_absolute_win_path(&path) {
        return Err(bad("target path is not absolute"));
    }
    Ok(Entry {
        seq: u32::try_from(u64_of(o, "seq")?).map_err(|_| bad("seq out of range"))?,
        rule_id: str_of(o, "rule_id")?,
        action,
        target: Target {
            pid: u32::try_from(u64_of(o, "pid")?).map_err(|_| bad("pid out of range"))?,
            created_filetime: str_of(o, "created_filetime")?
                .parse()
                .map_err(|_| bad("invalid created_filetime"))?,
            name: str_of(o, "name")?,
            path,
        },
        before: from,
        expected: to,
        state: EntryState::parse(&str_of(o, "state")?).ok_or_else(|| bad("unknown state"))?,
        updated_at_unix_ms: u64_of(o, "updated_at_unix_ms")?,
        error,
    })
}

fn is_absolute_win_path(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\"
}

fn u64_of(o: &Map<String, Value>, k: &str) -> Result<u64, JournalError> {
    o.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| JournalError::Corrupt(format!("missing or invalid `{k}`")))
}

fn str_of(o: &Map<String, Value>, k: &str) -> Result<String, JournalError> {
    o.get(k)
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| JournalError::Corrupt(format!("missing or invalid `{k}`")))
}

// ---------- file storage ----------

/// `journal.json` in a per-user directory (e.g. `%LOCALAPPDATA%\VibeBooster`).
pub struct FileStore {
    dir: PathBuf,
}

const MAX_JOURNAL_BYTES: u64 = 4 * 1024 * 1024;

impl FileStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join("journal.json")
    }

    fn io(e: std::io::Error) -> JournalError {
        JournalError::Io(e.kind().to_string())
    }
}

impl Store for FileStore {
    fn load(&mut self) -> Result<Option<Journal>, JournalError> {
        let p = self.path();
        match std::fs::metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Self::io(e)),
            Ok(m) if m.len() > MAX_JOURNAL_BYTES => {
                return Err(JournalError::Corrupt("larger than 4 MiB".into()));
            }
            Ok(_) => {}
        }
        let text = std::fs::read_to_string(&p).map_err(Self::io)?;
        let j = journal_from_json(&text)?;
        j.only_kind(true)?; // services belong to the machine journal (VIB-8b)
        Ok(Some(j))
    }

    fn save(&mut self, j: &Journal) -> Result<(), JournalError> {
        use std::io::Write;
        j.only_kind(true)?;
        std::fs::create_dir_all(&self.dir).map_err(Self::io)?;
        let tmp = self.dir.join("journal.json.tmp");
        let mut f = std::fs::File::create(&tmp).map_err(Self::io)?;
        f.write_all(journal_to_json(j).as_bytes())
            .map_err(Self::io)?;
        f.sync_all().map_err(Self::io)?;
        drop(f);
        // std rename = MoveFileExW(REPLACE_EXISTING): atomic on NTFS, but without
        // MOVEFILE_WRITE_THROUGH. Durable against a process crash (the OS still
        // runs and completes it). After power loss the rename may be lost, which
        // is harmless: priorities live in process memory, so every target is gone
        // and recovery marks it target_exited. Threat model VIB-8, review R2.
        std::fs::rename(&tmp, self.path()).map_err(Self::io)
    }

    fn clear(&mut self) -> Result<(), JournalError> {
        match std::fs::remove_file(self.path()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(Self::io(e)),
            _ => Ok(()),
        }
    }
}

/// Exclusive per-user session lock, released by the OS even if the process crashes.
pub struct SessionLock {
    _file: std::fs::File,
}

impl SessionLock {
    pub fn acquire(dir: &Path) -> Result<Self, JournalError> {
        std::fs::create_dir_all(dir).map_err(FileStore::io)?;
        let mut o = std::fs::OpenOptions::new();
        o.create(true).truncate(false).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            o.share_mode(0); // no other open allowed while held
        }
        // ponytail: non-Windows builds get no exclusivity; the product targets Windows.
        o.open(dir.join("session.lock"))
            .map(|f| Self { _file: f })
            .map_err(|e| match e.raw_os_error() {
                Some(32) => JournalError::Locked, // ERROR_SHARING_VIOLATION
                _ => FileStore::io(e),
            })
    }
}

impl SessionLock {
    /// Read-only probe: true if another process holds the lock. Creates nothing.
    pub fn is_held(dir: &Path) -> bool {
        std::fs::File::open(dir.join("session.lock")).is_err_and(|e| e.raw_os_error() == Some(32)) // ERROR_SHARING_VIOLATION
    }
}

// ---------- status (read-only) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No journal: nothing to restore.
    Idle,
    /// Changes are applied and recorded; `restore` would undo them.
    Active,
    /// Interrupted or unreadable journal: needs recovery before any new session.
    RecoveryRequired,
}

impl SessionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Active => "active",
            Self::RecoveryRequired => "recovery_required",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub journal_path: PathBuf,
    pub state: SessionState,
    pub lock_held: bool,
    pub journal: Option<Journal>,
    pub problem: Option<String>,
}

/// Reads the session state from `dir` without creating, locking or changing anything.
pub fn status(dir: &Path) -> Result<Status, JournalError> {
    let mut store = FileStore::new(dir);
    let (state, journal, problem) = match store.load() {
        Ok(None) => (SessionState::Idle, None, None),
        Ok(Some(j)) => {
            let (state, problem) = if j.entries.iter().any(|e| e.state == EntryState::Pending) {
                (
                    SessionState::RecoveryRequired,
                    Some("interrupted session: pending entries".to_string()),
                )
            } else if j.is_open() {
                (SessionState::Active, None)
            } else {
                (
                    SessionState::RecoveryRequired,
                    Some("finished session was not cleaned up".to_string()),
                )
            };
            (state, Some(j), problem)
        }
        Err(e @ (JournalError::Corrupt(_) | JournalError::UnsupportedVersion(_))) => {
            (SessionState::RecoveryRequired, None, Some(e.to_string()))
        }
        Err(e) => return Err(e),
    };
    Ok(Status {
        journal_path: store.path(),
        state,
        lock_held: SessionLock::is_held(dir),
        journal,
        problem,
    })
}

impl Status {
    pub fn to_json(&self) -> String {
        let journal = self.journal.as_ref().map(|j| {
            let mut counts = Map::new();
            for e in &j.entries {
                let n = counts.entry(e.state.as_str()).or_insert(Value::from(0u64));
                *n = Value::from(n.as_u64().unwrap_or(0) + 1);
            }
            json!({
                "session_id": j.session_id,
                "started_at_unix_ms": j.started_at_unix_ms,
                "entries": counts,
            })
        });
        json!({
            "schema_version": crate::SCHEMA_VERSION,
            "kind": "status",
            "journal_path": self.journal_path.to_string_lossy(),
            "session": self.state.as_str(),
            "lock_held": self.lock_held,
            "journal": journal,
            "problem": self.problem,
        })
        .to_string()
    }
}
