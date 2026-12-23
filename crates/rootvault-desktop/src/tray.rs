//! Optional system tray icon (StatusNotifierItem: native on KDE Plasma, through waybar or
//! similar bars on Hyprland and Sway, through the AppIndicator extension on GNOME). The
//! tray runs on its own thread; its menu sends [`TrayEvent`]s to the UI thread.

use ksni::blocking::TrayMethods;

use crate::config::APP_ID;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayEvent {
    Open,
    Lock,
    Quit,
}

struct Tray {
    tx: async_channel::Sender<TrayEvent>,
    unlocked: bool,
    unlocking: bool,
}

impl Tray {
    fn send(&self, ev: TrayEvent) {
        // The UI thread may be gone while the app quits; nothing to do then.
        let _ = self.tx.send_blocking(ev);
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        APP_ID.into()
    }

    fn title(&self) -> String {
        "Rootvault".into()
    }

    fn icon_name(&self) -> String {
        APP_ID.into()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "Rootvault".into(),
            description: if self.unlocked {
                "Unlocked".into()
            } else if self.unlocking {
                "Unlocking…".into()
            } else {
                "Locked".into()
            },
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(TrayEvent::Open);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::StandardItem;
        vec![
            StandardItem { label: "Open Rootvault".into(), activate: Box::new(|t: &mut Tray| t.send(TrayEvent::Open)), ..Default::default() }.into(),
            StandardItem {
                label: "Lock".into(),
                enabled: self.unlocked || self.unlocking,
                activate: Box::new(|t: &mut Tray| t.send(TrayEvent::Lock)),
                ..Default::default()
            }
            .into(),
            ksni::MenuItem::Separator,
            StandardItem { label: "Quit".into(), activate: Box::new(|t: &mut Tray| t.send(TrayEvent::Quit)), ..Default::default() }.into(),
        ]
    }
}

pub struct TrayHandle {
    handle: ksni::blocking::Handle<Tray>,
}

impl TrayHandle {
    pub fn set_lock_state(&self, unlocked: bool, unlocking: bool) {
        self.handle.update(|t| {
            t.unlocked = unlocked;
            t.unlocking = unlocking;
        });
    }

    pub fn shutdown(self) {
        let _ = self.handle.shutdown();
    }
}

/// Show the tray icon. Fails when the desktop has no StatusNotifierItem host.
pub fn start(unlocked: bool) -> Result<(TrayHandle, async_channel::Receiver<TrayEvent>), String> {
    let (tx, rx) = async_channel::unbounded();
    let handle = Tray { tx, unlocked, unlocking: false }.spawn().map_err(|e| e.to_string())?;
    Ok((TrayHandle { handle }, rx))
}
