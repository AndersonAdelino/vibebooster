//! Notification-area (tray) icon: `Shell_NotifyIconW` on a message-only window
//! owned by a dedicated thread. Left click shows the window; right click opens
//! a menu (Open / Quit). All `unsafe` of the GUI lives in this file.

use std::cell::RefCell;
use std::sync::mpsc::{Receiver, Sender, channel};
use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    DispatchMessageW, GetCursorPos, GetMessageW, HWND_MESSAGE, IDI_APPLICATION, LoadIconW,
    MF_STRING, MSG, PostMessageW, PostQuitMessage, RegisterClassW, SetForegroundWindow,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CLOSE,
    WM_CONTEXTMENU, WM_DESTROY, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayEvent {
    Show,
    Quit,
}

const WM_TRAY: u32 = WM_APP + 1;
const CMD_OPEN: usize = 1;
const CMD_QUIT: usize = 2;

/// Where events go and how to wake the UI.
type Sink = (Sender<TrayEvent>, Box<dyn Fn()>);

thread_local! {
    /// One per tray thread.
    static SINK: RefCell<Option<Sink>> = const { RefCell::new(None) };
}

/// Removes the icon and ends the tray thread when dropped.
pub struct Tray {
    hwnd: isize,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Tray {
    fn drop(&mut self) {
        // SAFETY: posting to a window handle is safe even if the window is already
        // gone (the call then fails harmlessly). WM_CLOSE makes the tray thread
        // delete the icon and exit its message loop.
        unsafe { PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0) };
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn emit(ev: TrayEvent) {
    SINK.with(|s| {
        if let Some((tx, wake)) = &*s.borrow() {
            let _ = tx.send(ev);
            wake();
        }
    });
}

/// Starts the tray thread. `wake` is called after each event (e.g. egui's
/// `request_repaint`). Returns `None` if the icon could not be created.
pub fn spawn(wake: impl Fn() + Send + 'static) -> Option<(Tray, Receiver<TrayEvent>)> {
    let (tx, rx) = channel();
    let (hwnd_tx, hwnd_rx) = channel::<isize>();
    let thread = std::thread::spawn(move || {
        SINK.with(|s| *s.borrow_mut() = Some((tx, Box::new(wake))));
        let Some(hwnd) = create_window() else {
            let _ = hwnd_tx.send(0);
            return;
        };
        if !add_icon(hwnd) {
            // SAFETY: `hwnd` was created on this thread and is destroyed once.
            unsafe { DestroyWindow(hwnd) };
            let _ = hwnd_tx.send(0);
            return;
        }
        let _ = hwnd_tx.send(hwnd as isize);
        run_loop();
    });
    match hwnd_rx.recv() {
        Ok(h) if h != 0 => Some((
            Tray {
                hwnd: h,
                thread: Some(thread),
            },
            rx,
        )),
        _ => {
            let _ = thread.join();
            None
        }
    }
}

fn create_window() -> Option<HWND> {
    let class = wide("VibeBoosterTray");
    // SAFETY: null = this executable's module handle.
    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    let wc = WNDCLASSW {
        lpfnWndProc: Some(wndproc),
        hInstance: hinst,
        lpszClassName: class.as_ptr(),
        ..Default::default()
    };
    // SAFETY: `wc` is fully initialised and `class` outlives the call. A second
    // registration (class exists) fails and is fine: CreateWindowExW still works.
    unsafe { RegisterClassW(&wc) };
    // SAFETY: valid class name; HWND_MESSAGE parent makes an invisible,
    // message-only window; all other pointers are null as documented.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            std::ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            std::ptr::null_mut(),
            hinst,
            std::ptr::null(),
        )
    };
    (!hwnd.is_null()).then_some(hwnd)
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    let mut nid = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        ..Default::default()
    };
    let tip = wide("VibeBooster");
    nid.szTip[..tip.len()].copy_from_slice(&tip);
    nid
}

fn add_icon(hwnd: HWND) -> bool {
    let mut nid = icon_data(hwnd);
    nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    nid.uCallbackMessage = WM_TRAY;
    // SAFETY: null instance + a predefined IDI_* id loads a shared system icon.
    nid.hIcon = unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) };
    // SAFETY: `nid` is a fully initialised NOTIFYICONDATAW with cbSize set.
    unsafe { Shell_NotifyIconW(NIM_ADD, &nid) != 0 }
}

fn run_loop() {
    let mut msg = MSG::default();
    // SAFETY: standard message loop on the thread that owns the window; `msg` is
    // a valid out-pointer. GetMessageW returns 0 on WM_QUIT and -1 on error.
    while unsafe { GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) } > 0 {
        // SAFETY: `msg` was filled by GetMessageW.
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn show_menu(hwnd: HWND) {
    // SAFETY: menu created, used and destroyed on this thread; strings outlive
    // the AppendMenuW calls; `pt` is a valid out-pointer. SetForegroundWindow is
    // required so the menu closes when the user clicks elsewhere (documented).
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return;
        }
        let (open, quit) = (wide("Open VibeBooster"), wide("Quit"));
        AppendMenuW(menu, MF_STRING, CMD_OPEN, open.as_ptr());
        AppendMenuW(menu, MF_STRING, CMD_QUIT, quit.as_ptr());
        let mut pt = POINT::default();
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            menu,
            TPM_RETURNCMD | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            0,
            hwnd,
            std::ptr::null(),
        );
        DestroyMenu(menu);
        match cmd as usize {
            CMD_OPEN => emit(TrayEvent::Show),
            CMD_QUIT => emit(TrayEvent::Quit),
            _ => {}
        }
    }
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            match lp as u32 & 0xFFFF {
                WM_LBUTTONUP => emit(TrayEvent::Show),
                WM_RBUTTONUP | WM_CONTEXTMENU => show_menu(hwnd),
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            let nid = icon_data(hwnd);
            // SAFETY: same icon id/window as NIM_ADD; then destroy our own window.
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &nid);
                DestroyWindow(hwnd);
            }
            0
        }
        WM_DESTROY => {
            // SAFETY: ends this thread's message loop.
            unsafe { PostQuitMessage(0) };
            0
        }
        // SAFETY: default handling for every other message, same arguments.
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}
