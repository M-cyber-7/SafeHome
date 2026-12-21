use crate::{
    client::DaemonClient,
    local::{self, LocalSetup},
    sync::{self, Cache, Sink},
};
use netguard_client_core::{
    validate_token, validate_url, Alert, Connection, DeviceDetail, Result, Snapshot, Trust,
    DEFAULT_URL,
};
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
use tauri::{
    image::Image,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Emitter, Manager, State,
};
use tauri_plugin_notification::NotificationExt;
use tokio::{
    sync::{Mutex as AsyncMutex, Notify},
    task::JoinHandle,
};
use url::Url;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    daemon_url: String,
}
fn load(path: &Path) -> Option<Url> {
    let mut text = String::new();
    std::fs::File::open(path)
        .ok()?
        .take(8193)
        .read_to_string(&mut text)
        .ok()?;
    if text.len() > 8192 {
        return None;
    }
    let settings: Settings = serde_json::from_str(&text).ok()?;
    validate_url(&settings.daemon_url).ok()
}
fn save(path: &Path, url: &Url) -> Result<()> {
    let parent = path.parent().ok_or("Invalid settings location")?;
    std::fs::create_dir_all(parent).map_err(|_| "Cannot create settings directory")?;
    let mut file = tempfile::NamedTempFile::new_in(parent).map_err(|_| "Cannot write settings")?;
    let bytes = serde_json::to_vec(&Settings {
        daemon_url: url.to_string(),
    })
    .map_err(|_| "Cannot encode settings")?;
    file.write_all(&bytes)
        .map_err(|_| "Cannot write settings")?;
    file.persist(path).map_err(|_| "Cannot save settings")?;
    Ok(())
}
fn entry(url: &Url) -> keyring::Result<keyring::Entry> {
    keyring::Entry::new("netguard-lan", url.as_str())
}

#[derive(Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum TokenStorage {
    Saved,
    SessionOnly,
}

fn token_storage(result: keyring::Result<()>) -> Result<TokenStorage> {
    match result {
        Ok(()) => Ok(TokenStorage::Saved),
        Err(keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_))
            if cfg!(windows) =>
        {
            Ok(TokenStorage::SessionOnly)
        }
        Err(_) => Err("Cannot store token in OS credential store"),
    }
}

fn credential(url: &Url, token: Option<String>) -> Result<(String, TokenStorage)> {
    match token {
        Some(token) => {
            let storage = token_storage(entry(url).and_then(|entry| entry.set_password(&token)))?;
            Ok((token, storage))
        }
        None => {
            let token = entry(url)
                .and_then(|entry| entry.get_password())
                .map_err(|_| "No accessible saved token; enter a token")?;
            validate_token(&token)?;
            Ok((token, TokenStorage::Saved))
        }
    }
}
struct Active {
    client: DaemonClient,
    task: JoinHandle<()>,
    refresh: Arc<Notify>,
}
struct Control {
    active: Option<Active>,
    url: Url,
}
impl Control {
    async fn stop(&mut self) {
        if let Some(active) = self.active.take() {
            active.task.abort();
            let _ = active.task.await;
        }
    }
}
struct AppState {
    path: PathBuf,
    cache: Cache,
    control: AsyncMutex<Control>,
}
#[derive(Clone)]
struct Desktop(AppHandle);
impl Sink for Desktop {
    fn publish(&self, snapshot: &Snapshot) {
        let _ = self.0.emit_to("main", "netguard:snapshot", snapshot);
        if let Some(tray) = self.0.tray_by_id("netguard") {
            let count = snapshot.status.as_ref().map_or(0, |s| s.alerts_unacked);
            let _ = tray.set_icon(Some(tray_image(self.0.default_window_icon(), count)));
            let _ = tray.set_tooltip(Some(format!(
                "SafeHome: {count} unacknowledged alerts ({})",
                snapshot.message
            )));
        }
    }
    fn alert(&self, alert: &Alert) {
        let Some(state) = self.0.try_state::<AppState>() else {
            return;
        };
        let Ok(cache) = state.cache.lock() else {
            return;
        };
        let origin = cache.daemon_url.clone();
        drop(cache);
        let _ = self
            .0
            .notification()
            .builder()
            .title("SafeHome security alert")
            .body(format!(
                "{:?} severity. Open SafeHome to review.",
                alert.severity
            ))
            .extra("netguard_alert_id", alert.id)
            .extra("netguard_origin", origin)
            .show();
    }
}
// Keep the SafeHome identity visible while idle, prioritizing the alert count when nonzero.
fn tray_image(default_icon: Option<&Image<'_>>, count: u64) -> Image<'static> {
    if count == 0 {
        if let Some(icon) = default_icon {
            return icon.clone().to_owned();
        }
    }
    badge(count)
}

// Draw a local 32px numeric badge; no image/network dependency.
fn badge(count: u64) -> Image<'static> {
    const DIGITS: [[u8; 5]; 11] = [
        [7, 5, 5, 5, 7],
        [2, 6, 2, 2, 7],
        [7, 1, 7, 4, 7],
        [7, 1, 7, 1, 7],
        [5, 5, 7, 1, 1],
        [7, 4, 7, 1, 7],
        [7, 4, 7, 5, 7],
        [7, 1, 1, 1, 1],
        [7, 5, 7, 5, 7],
        [7, 5, 7, 1, 7],
        [0, 2, 7, 2, 0],
    ];
    let mut pixels = vec![0u8; 32 * 32 * 4];
    let color = if count == 0 {
        [32, 91, 75, 255]
    } else {
        [158, 43, 43, 255]
    };
    for y in 2..30 {
        for x in 2..30 {
            pixels[(y * 32 + x) * 4..(y * 32 + x) * 4 + 4].copy_from_slice(&color);
        }
    }
    let label = if count > 99 {
        "99+".to_owned()
    } else {
        count.to_string()
    };
    let scale = if label.len() > 2 { 2 } else { 3 };
    let width = (label.len() * 4 - 1) * scale;
    let start = (32 - width) / 2;
    for (i, ch) in label.bytes().enumerate() {
        let digit = if ch == b'+' {
            10
        } else {
            usize::from(ch - b'0')
        };
        for (y, row) in DIGITS[digit].iter().enumerate() {
            for x in 0..3 {
                if row & (1 << (2 - x)) != 0 {
                    for dy in 0..scale {
                        for dx in 0..scale {
                            let px = start + i * 4 * scale + x * scale + dx;
                            let py = (32 - 5 * scale) / 2 + y * scale + dy;
                            pixels[(py * 32 + px) * 4..(py * 32 + px) * 4 + 4]
                                .copy_from_slice(&[255, 255, 255, 255]);
                        }
                    }
                }
            }
        }
    }
    Image::new_owned(pixels, 32, 32)
}
#[tauri::command]
fn get_state(state: State<'_, AppState>) -> Result<Snapshot> {
    state
        .cache
        .lock()
        .map(|s| s.clone())
        .map_err(|_| "Client state unavailable")
}
#[tauri::command]
async fn connect(
    app: AppHandle,
    state: State<'_, AppState>,
    daemon_url: String,
    token: Option<String>,
) -> Result<TokenStorage> {
    let url = validate_url(&daemon_url)?;
    connect_to(app, &state, url, token).await
}

#[tauri::command]
async fn connect_local(app: AppHandle, state: State<'_, AppState>) -> Result<TokenStorage> {
    let token = tokio::task::spawn_blocking(local::read_installed_token)
        .await
        .map_err(|_| "Cannot read the local daemon token")??;
    connect_to(app, &state, validate_url(DEFAULT_URL)?, Some(token)).await
}

#[tauri::command]
fn local_setup_options(state: State<'_, AppState>) -> LocalSetup {
    local::options(!state.path.exists())
}

#[tauri::command]
async fn configure_local(interface: String, subnet: String, authorized: bool) -> Result<()> {
    tokio::task::spawn_blocking(move || local::configure(&interface, &subnet, authorized))
        .await
        .map_err(|_| "Could not configure local monitoring")?
}

async fn connect_to(
    app: AppHandle,
    state: &AppState,
    url: Url,
    token: Option<String>,
) -> Result<TokenStorage> {
    if let Some(ref token) = token {
        validate_token(token)?;
    }
    let mut control = state.control.lock().await;
    let key_url = url.clone();
    let (password, storage) = tokio::task::spawn_blocking(move || credential(&key_url, token))
        .await
        .map_err(|_| "Credential operation failed")??;
    let client = DaemonClient::new(url.clone(), &password)?;
    drop(password);
    save(&state.path, &url)?;
    control.stop().await;
    let sink = Desktop(app);
    sync::update(&state.cache, &sink, |s| {
        if control.url != url {
            *s = Snapshot::empty(url.to_string());
        }
        s.connection = if s.status.is_some() {
            Connection::Stale
        } else {
            Connection::Connecting
        };
        s.message = "Connecting to daemon".into();
    });
    control.url = url;
    let refresh = Arc::new(Notify::new());
    let task = tokio::spawn(sync::run(
        client.clone(),
        state.cache.clone(),
        refresh.clone(),
        sink,
    ));
    control.active = Some(Active {
        client,
        task,
        refresh,
    });
    Ok(storage)
}
#[tauri::command]
async fn disconnect(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    let mut control = state.control.lock().await;
    control.stop().await;
    sync::update(&state.cache, &Desktop(app), |s| {
        s.connection = if s.status.is_some() {
            Connection::Stale
        } else {
            Connection::Disconnected
        };
        s.message = "Disconnected".into();
    });
    Ok(())
}
#[tauri::command]
async fn forget_token(app: AppHandle, state: State<'_, AppState>) -> Result<()> {
    let mut control = state.control.lock().await;
    let url = control.url.clone();
    control.stop().await;
    let sink = Desktop(app);
    sync::update(&state.cache, &sink, |s| {
        *s = Snapshot::empty(url.to_string())
    });
    tokio::task::spawn_blocking(move || {
        match entry(&url).and_then(|entry| entry.delete_credential()) {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(_) => Err("Cannot remove saved token"),
        }
    })
    .await
    .map_err(|_| "Credential operation failed")?
}
#[tauri::command]
async fn device_detail(state: State<'_, AppState>, mac: String) -> Result<DeviceDetail> {
    let control = state.control.lock().await;
    control
        .active
        .as_ref()
        .ok_or("Not connected")?
        .client
        .detail(&mac)
        .await
}
#[tauri::command]
async fn set_trust(state: State<'_, AppState>, mac: String, trust: Trust) -> Result<()> {
    let control = state.control.lock().await;
    let active = control.active.as_ref().ok_or("Not connected")?;
    active.client.trust(&mac, trust).await?;
    active.refresh.notify_one();
    Ok(())
}
#[tauri::command]
async fn ack_alert(state: State<'_, AppState>, id: u64) -> Result<()> {
    let control = state.control.lock().await;
    let active = control.active.as_ref().ok_or("Not connected")?;
    active.client.ack(id).await?;
    active.refresh.notify_one();
    Ok(())
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct AlertFocus {
    id: u64,
    origin: String,
}

fn notification_focus(
    action: &tauri_plugin_notification::ActionPerformed,
    origin: &str,
) -> Option<AlertFocus> {
    if action.action_id() != "tap" {
        return None;
    }
    let extra = action.notification()?.extra();
    let id = extra.get("netguard_alert_id")?.as_u64()?;
    if !(1..=9_007_199_254_740_991).contains(&id)
        || extra.get("netguard_origin")?.as_str()? != origin
    {
        return None;
    }
    Some(AlertFocus {
        id,
        origin: origin.to_owned(),
    })
}

fn show(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}
pub fn run() {
    let result = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let path = app.path().app_config_dir()?.join("settings.json");
            let url = load(&path)
                .unwrap_or_else(|| Url::parse(DEFAULT_URL).expect("constant daemon URL"));
            app.manage(AppState {
                path,
                cache: Arc::new(Mutex::new(Snapshot::empty(url.to_string()))),
                control: AsyncMutex::new(Control { active: None, url }),
            });
            let handle = app.handle().clone();
            app.notification().on_action(move |action| {
                let Some(state) = handle.try_state::<AppState>() else {
                    return;
                };
                let Ok(cache) = state.cache.lock() else {
                    return;
                };
                let focus = notification_focus(action, &cache.daemon_url);
                drop(cache);
                if let Some(focus) = focus {
                    show(&handle);
                    let _ = handle.emit_to("main", "netguard:alert-focus", focus);
                }
            })?;
            let open = MenuItem::with_id(app, "open", "Open SafeHome", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &quit])?;
            TrayIconBuilder::with_id("netguard")
                .icon(tray_image(app.default_window_icon(), 0))
                .tooltip("SafeHome: disconnected")
                .menu(&menu)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => show(app),
                    "quit" => app.exit(0),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show(tray.app_handle());
                    }
                })
                .build(app)?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            connect,
            connect_local,
            local_setup_options,
            configure_local,
            disconnect,
            forget_token,
            device_detail,
            set_trust,
            ack_alert
        ])
        .run(tauri::generate_context!());
    if result.is_err() {
        eprintln!("SafeHome desktop failed to start");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keyring_platform_failure_allows_only_a_windows_session() {
        let error = keyring::Error::PlatformFailure(Box::new(std::io::Error::from_raw_os_error(8)));
        assert_eq!(token_storage(Ok(())), Ok(TokenStorage::Saved));
        if cfg!(windows) {
            assert_eq!(token_storage(Err(error)), Ok(TokenStorage::SessionOnly));
            assert_eq!(json!(TokenStorage::SessionOnly), "sessionOnly");
        } else {
            assert_eq!(
                token_storage(Err(error)),
                Err("Cannot store token in OS credential store")
            );
        }
        assert_eq!(
            token_storage(Err(keyring::Error::TooLong("token".into(), 1280))),
            Err("Cannot store token in OS credential store")
        );
    }

    #[test]
    fn tray_uses_brand_when_idle_and_retains_alert_badge() {
        let brand = Image::new_owned(vec![0, 120, 255, 255], 1, 1);
        let idle = tray_image(Some(&brand), 0);
        assert_eq!(idle.rgba(), brand.rgba());
        let active = tray_image(Some(&brand), 12);
        assert_eq!((active.width(), active.height()), (32, 32));
        assert_eq!(active.rgba(), badge(12).rgba());
        assert_eq!(tray_image(None, 0).rgba(), badge(0).rgba());
    }

    fn action(kind: &str, id: u64, origin: &str) -> tauri_plugin_notification::ActionPerformed {
        serde_json::from_value(
            json!({"actionId": kind, "notification": {"id": 0, "extra": {
                "netguard_alert_id": id, "netguard_origin": origin
            }}}),
        )
        .expect("notification action")
    }

    #[test]
    fn notification_click_matches_only_current_daemon_and_safe_alert_id() {
        let origin = DEFAULT_URL;
        assert_eq!(
            notification_focus(&action("tap", 42, origin), origin),
            Some(AlertFocus {
                id: 42,
                origin: origin.into()
            })
        );
        assert_eq!(
            notification_focus(&action("dismiss", 42, origin), origin),
            None
        );
        assert_eq!(
            notification_focus(&action("tap", 42, "https://other.example"), origin),
            None
        );
        assert_eq!(notification_focus(&action("tap", 0, origin), origin), None);
        assert_eq!(
            notification_focus(&action("tap", 9_007_199_254_740_992, origin), origin),
            None
        );
    }
}
