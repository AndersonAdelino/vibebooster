//! Protection Engine: decides which processes must never be acted on.
//!
//! Fail-closed. A process is *not protected* only when its identity is fully
//! known (opened, creation time, path) and no rule below matches it. Executable
//! names are used only to add protection, never to remove it. "Not protected"
//! means "a future, explicitly consented rule may consider it"; this crate
//! performs no actions.

use crate::{Access, Process, Snapshot};
use std::collections::{HashMap, HashSet, VecDeque};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reason {
    /// VibeBooster itself.
    Scanner,
    /// Not readable, exited, or missing creation time / path.
    UnknownIdentity,
    /// Our own session or the Windows directory is unknown, so the session and
    /// OS-component rules cannot be evaluated: everything is protected.
    PolicyInputUnknown,
    /// Session 0 (services) or another user's session.
    OtherSession,
    /// Denylisted OS or security component, by name.
    CriticalSystem,
    /// Image is under the Windows directory.
    WindowsComponent,
    /// Development workspace process (agent, editor, terminal, runtime...).
    Workspace(Category),
    /// Descends from a workspace process (PID of the nearest one).
    DescendantOf(u32),
    /// Ancestor of a workspace process (PID of the nearest one).
    AncestorOf(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Category {
    AgentOrEditor,
    Terminal,
    GitOrCredentials,
    Runtime,
    Virtualization,
}

/// Verdict for one process identity (PID + creation time).
#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub pid: u32,
    pub created_filetime: Option<u64>,
    /// Empty = not protected.
    pub reasons: Vec<Reason>,
}

impl Verdict {
    pub fn is_protected(&self) -> bool {
        !self.reasons.is_empty()
    }
}

/// Verdicts in the same order as `Snapshot::processes`.
#[derive(Debug, Clone, PartialEq)]
pub struct ProtectionSet {
    pub verdicts: Vec<Verdict>,
}

impl ProtectionSet {
    /// Fail-closed lookup for a future planner: anything not found with exactly
    /// this PID + creation time, or with any reason, is protected.
    pub fn is_protected(&self, pid: u32, created_filetime: u64) -> bool {
        !self.verdicts.iter().any(|v| {
            v.pid == pid && v.created_filetime == Some(created_filetime) && !v.is_protected()
        })
    }
}

// All names lowercase. Matching is ASCII case-insensitive on the Tool Help exe name.

/// OS and security components. Most also live under the Windows directory or in
/// session 0; the name rule covers them when the path is unreadable or elsewhere
/// (e.g. Defender's platform folder).
const CRITICAL: &[&str] = &[
    "system",
    "registry",
    "memory compression",
    "secure system",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "fontdrvhost.exe",
    "dwm.exe",
    "explorer.exe",
    "sihost.exe",
    "ctfmon.exe",
    "conhost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "dllhost.exe",
    "wudfhost.exe",
    "logonui.exe",
    "userinit.exe",
    "lockapp.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "msmpeng.exe",
    "nissrv.exe",
    "mpdefendercoreservice.exe",
    "securityhealthservice.exe",
    "securityhealthsystray.exe",
    "smartscreen.exe",
    "defendersessionhelper.exe",
    // Driver/hardware helpers outside the Windows directory. Name lists can't cover
    // every vendor; publisher/signature checks (F02) are the upgrade path.
    "nvcontainer.exe",
];

const WORKSPACE: &[(Category, &[&str])] = &[
    (
        Category::AgentOrEditor,
        &[
            "orca.exe",
            "claude.exe",
            "codex.exe",
            "opencode.exe",
            "code.exe",
            "code - insiders.exe",
            "cursor.exe",
            "windsurf.exe",
            "zed.exe",
            "devenv.exe",
            "idea64.exe",
            "pycharm64.exe",
            "webstorm64.exe",
            "rider64.exe",
            "clion64.exe",
            "goland64.exe",
            "rustrover64.exe",
            "sublime_text.exe",
            "nvim.exe",
            "vim.exe",
        ],
    ),
    (
        Category::Terminal,
        &[
            "windowsterminal.exe",
            "openconsole.exe",
            "wt.exe",
            "pwsh.exe",
            "powershell.exe",
            "cmd.exe",
            "bash.exe",
            "sh.exe",
            "mintty.exe",
            "wezterm-gui.exe",
            "alacritty.exe",
        ],
    ),
    (
        Category::GitOrCredentials,
        &[
            "git.exe",
            "git-remote-https.exe",
            "git-credential-manager.exe",
            "ssh.exe",
            "ssh-agent.exe",
            "gpg.exe",
            "gpg-agent.exe",
            "gh.exe",
            "op.exe",
            "1password.exe",
            "keepassxc.exe",
            "bitwarden.exe",
        ],
    ),
    (
        Category::Runtime,
        &[
            "node.exe",
            "python.exe",
            "pythonw.exe",
            "py.exe",
            "uv.exe",
            "deno.exe",
            "bun.exe",
            "rustc.exe",
            "cargo.exe",
            "rust-analyzer.exe",
            "java.exe",
            "javaw.exe",
            "dotnet.exe",
            "go.exe",
            "gopls.exe",
            "php.exe",
            "ruby.exe",
        ],
    ),
    (
        Category::Virtualization,
        &[
            "wsl.exe",
            "wslhost.exe",
            "wslservice.exe",
            "wslrelay.exe",
            "vmmem",
            "vmmemwsl",
            "vmcompute.exe",
            "vmwp.exe",
            "docker desktop.exe",
            "docker.exe",
            "dockerd.exe",
            "com.docker.backend.exe",
            "com.docker.build.exe",
            "com.docker.proxy.exe",
            "podman.exe",
        ],
    ),
];

fn is(name: &str, list: &[&str]) -> bool {
    list.iter().any(|n| n.eq_ignore_ascii_case(name))
}

/// Protection reasons for a service, from its executable path (VIB-8b, H1).
/// Services run in session 0, so the process rules about sessions and trees do
/// not apply; what matters is what the binary is. Unknown Windows directory =
/// protected.
pub(crate) fn service_reasons(exe: &str, windows_dir: Option<&str>) -> Vec<Reason> {
    let mut r = Vec::new();
    let file = exe.rsplit('\\').next().unwrap_or(exe);
    match windows_dir {
        None => r.push(Reason::PolicyInputUnknown),
        Some(w) if under_dir(exe, w) => r.push(Reason::WindowsComponent),
        Some(_) => {}
    }
    let lower = exe.to_ascii_lowercase();
    if is(file, CRITICAL) || lower.contains("\\windows defender\\") {
        r.push(Reason::CriticalSystem);
    }
    if let Some(c) = workspace_category(file) {
        r.push(Reason::Workspace(c));
    }
    r
}

pub(crate) fn workspace_category(name: &str) -> Option<Category> {
    WORKSPACE
        .iter()
        .find(|(_, names)| is(name, names))
        .map(|(c, _)| *c)
}

fn under_dir(path: &str, dir: &str) -> bool {
    let dir = dir.trim_end_matches('\\');
    path.len() > dir.len()
        && path.as_bytes()[dir.len()] == b'\\'
        && path.is_char_boundary(dir.len())
        && path[..dir.len()].eq_ignore_ascii_case(dir)
}

pub fn protect(s: &Snapshot) -> ProtectionSet {
    let ps = &s.processes;
    let own_session = ps
        .iter()
        .find(|p| p.pid == s.scanner_pid)
        .and_then(|p| p.details.session_id);
    let policy_known = own_session.is_some() && s.windows_dir.is_some();

    let mut reasons: Vec<Vec<Reason>> = ps
        .iter()
        .map(|p| base_reasons(p, s, own_session, policy_known))
        .collect();

    // Tree edges, only where the parent link is plausible.
    let index: HashMap<u32, usize> = ps.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
    let parent: Vec<Option<usize>> = ps
        .iter()
        .map(|c| {
            let &pi = index.get(&c.parent_pid)?;
            valid_parent(&ps[pi], c).then_some(pi)
        })
        .collect();
    let mut children: Vec<Vec<usize>> = vec![Vec::new(); ps.len()];
    for (ci, p) in parent.iter().enumerate() {
        if let Some(pi) = *p {
            children[pi].push(ci);
        }
    }

    let roots: Vec<usize> = (0..ps.len())
        .filter(|&i| reasons[i].iter().any(|r| matches!(r, Reason::Workspace(_))))
        .collect();

    // Multi-source BFS: each descendant records its nearest workspace root.
    let mut seen: HashSet<usize> = roots.iter().copied().collect();
    let mut queue: VecDeque<(usize, u32)> = roots.iter().map(|&i| (i, ps[i].pid)).collect();
    while let Some((i, root_pid)) = queue.pop_front() {
        for &c in &children[i] {
            if seen.insert(c) {
                reasons[c].push(Reason::DescendantOf(root_pid));
                queue.push_back((c, root_pid));
            }
        }
    }

    // Ancestors up to the top of the tree; `visited` guards against PID-reuse cycles.
    for &r in &roots {
        let mut visited = HashSet::from([r]);
        let mut cur = parent[r];
        while let Some(a) = cur {
            if !visited.insert(a) {
                break;
            }
            if !reasons[a]
                .iter()
                .any(|x| matches!(x, Reason::AncestorOf(_)))
            {
                reasons[a].push(Reason::AncestorOf(ps[r].pid));
            }
            cur = parent[a];
        }
    }

    ProtectionSet {
        verdicts: ps
            .iter()
            .zip(reasons)
            .map(|(p, reasons)| Verdict {
                pid: p.pid,
                created_filetime: p.details.created_filetime,
                reasons,
            })
            .collect(),
    }
}

fn base_reasons(
    p: &Process,
    s: &Snapshot,
    own_session: Option<u32>,
    policy_known: bool,
) -> Vec<Reason> {
    let d = &p.details;
    let mut r = Vec::new();
    if p.pid == s.scanner_pid {
        r.push(Reason::Scanner);
    }
    if p.access != Access::Ok || d.created_filetime.is_none() || d.path.is_none() {
        r.push(Reason::UnknownIdentity);
    }
    if !policy_known {
        r.push(Reason::PolicyInputUnknown);
    }
    if matches!(d.session_id, Some(x) if Some(x) != own_session) {
        r.push(Reason::OtherSession);
    }
    if p.pid == 4 || is(&p.name, CRITICAL) {
        r.push(Reason::CriticalSystem);
    }
    if let (Some(path), Some(win)) = (&d.path, &s.windows_dir)
        && under_dir(path, win)
    {
        r.push(Reason::WindowsComponent);
    }
    if let Some(c) = workspace_category(&p.name) {
        r.push(Reason::Workspace(c));
    }
    r
}

/// A Tool Help parent PID may belong to a process that exited and whose PID was
/// reused. A parent created after its child is provably not the real parent.
/// When either creation time is unknown the link is kept: here it can only add
/// protection.
pub(crate) fn valid_parent(parent: &Process, child: &Process) -> bool {
    if parent.pid == child.pid {
        return false;
    }
    match (
        parent.details.created_filetime,
        child.details.created_filetime,
    ) {
        (Some(p), Some(c)) => p <= c,
        _ => true,
    }
}

impl Reason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Scanner => "scanner",
            Self::UnknownIdentity => "unknown_identity",
            Self::PolicyInputUnknown => "policy_input_unknown",
            Self::OtherSession => "other_session",
            Self::CriticalSystem => "critical_system",
            Self::WindowsComponent => "windows_component",
            Self::Workspace(Category::AgentOrEditor) => "workspace_agent_or_editor",
            Self::Workspace(Category::Terminal) => "workspace_terminal",
            Self::Workspace(Category::GitOrCredentials) => "workspace_git_or_credentials",
            Self::Workspace(Category::Runtime) => "workspace_runtime",
            Self::Workspace(Category::Virtualization) => "workspace_virtualization",
            Self::DescendantOf(_) => "descendant_of_workspace",
            Self::AncestorOf(_) => "ancestor_of_workspace",
        }
    }

    /// PID of the related workspace process, for tree reasons.
    pub fn related_pid(self) -> Option<u32> {
        match self {
            Self::DescendantOf(p) | Self::AncestorOf(p) => Some(p),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::under_dir;

    #[test]
    fn windows_dir_prefix_is_case_insensitive_and_component_bounded() {
        assert!(under_dir(r"C:\WINDOWS\System32\a.exe", r"C:\Windows"));
        assert!(under_dir(r"c:\windows\a.exe", r"C:\Windows\"));
        assert!(!under_dir(r"C:\WindowsApps\a.exe", r"C:\Windows"));
        assert!(!under_dir(r"C:\Windows", r"C:\Windows"));
        assert!(!under_dir(r"D:\Tools\a.exe", r"C:\Windows"));
        assert!(!under_dir("C:\\Windoé\\a.exe", r"C:\Windows")); // non-char-boundary safe
    }
}
