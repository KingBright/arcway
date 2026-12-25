use crate::config::{self, Profile};
use crate::ipc::UiNotifier;
use crate::keychain;
use crate::vpn::{VpnManager, VpnPhase};
use anyhow::Result;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, ProtocolObject};
use objc2::{DefinedClass, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSApplicationActivationPolicy, NSApplicationDelegate, NSBackingStoreType,
    NSBezelStyle, NSButton, NSButtonType, NSColor, NSControlStateValueOff, NSControlStateValueOn,
    NSFont, NSImage, NSMenu, NSMenuDelegate, NSMenuItem, NSPopUpButton, NSScrollView,
    NSSecureTextField, NSStatusBar, NSStatusItem, NSTextField, NSTextView,
    NSVariableStatusItemLength, NSWindow, NSWindowDelegate, NSWindowStyleMask,
};
use objc2_foundation::{
    MainThreadMarker, NSNotification, NSObject, NSObjectProtocol, NSPoint, NSRect, NSSize,
    NSString, NSTimer,
};
use std::cell::{Cell, RefCell};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

pub struct UiBridge {
    open_settings: AtomicBool,
    open_profile: Mutex<Option<String>>,
    needs_refresh: AtomicBool,
    shutdown: AtomicBool,
}

impl UiBridge {
    pub fn new() -> Self {
        Self {
            open_settings: AtomicBool::new(false),
            open_profile: Mutex::new(None),
            needs_refresh: AtomicBool::new(true),
            shutdown: AtomicBool::new(false),
        }
    }

    pub fn request_refresh_direct(&self) {
        self.needs_refresh.store(true, Ordering::Release);
    }
}

impl UiNotifier for UiBridge {
    fn request_open_settings(&self, profile: Option<String>) {
        if let Ok(mut g) = self.open_profile.lock() {
            *g = profile;
        }
        self.open_settings.store(true, Ordering::Release);
    }

    fn request_refresh(&self) {
        self.needs_refresh.store(true, Ordering::Release);
    }

    fn request_shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
    }
}

struct SettingsWindowWidgets {
    window: Retained<NSWindow>,
    profile_popup: Retained<NSPopUpButton>,
    name_field: Retained<NSTextField>,
    server_field: Retained<NSTextField>,
    port_field: Retained<NSTextField>,
    username_field: Retained<NSTextField>,
    password_field: Retained<NSSecureTextField>,
    socks_field: Retained<NSTextField>,
    http_field: Retained<NSTextField>,
    remember_check: Retained<NSButton>,
    auto_connect_check: Retained<NSButton>,
    auto_reconnect_check: Retained<NSButton>,
    connect_btn: Retained<NSButton>,
    disconnect_btn: Retained<NSButton>,
    status_label: Retained<NSTextField>,
    log_view: Retained<NSTextView>,
    profile_ids: RefCell<Vec<String>>,
    selected_profile_id: RefCell<String>,
}

struct DelegateIvars {
    vpn: Arc<VpnManager>,
    bridge: Arc<UiBridge>,
    status_item: RefCell<Option<Retained<NSStatusItem>>>,
    menu: RefCell<Option<Retained<NSMenu>>>,
    timer: RefCell<Option<Retained<NSTimer>>>,
    widgets: RefCell<Option<SettingsWindowWidgets>>,
    last_badge_key: RefCell<String>,
    last_log_count: Cell<usize>,
}

define_class!(
    #[unsafe(super = NSObject)]
    #[thread_kind = MainThreadOnly]
    #[ivars = DelegateIvars]
    struct AppDelegate;

    unsafe impl NSObjectProtocol for AppDelegate {}

    unsafe impl NSApplicationDelegate for AppDelegate {
        #[unsafe(method(applicationDidFinishLaunching:))]
        fn did_finish_launching(&self, _notification: &NSNotification) {
            let mtm = self.mtm();
            let app = NSApplication::sharedApplication(mtm);
            app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);

            let status_bar = NSStatusBar::systemStatusBar();
            let item = status_bar.statusItemWithLength(NSVariableStatusItemLength);
            apply_status_bar_icon(&item, mtm, VpnPhase::Disconnected, "Arcway（弧渡）— 未连接");

            let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Arcway"));
            menu.setAutoenablesItems(false);
            menu.setDelegate(Some(ProtocolObject::from_ref(self)));
            item.setMenu(Some(&menu));

            *self.ivars().status_item.borrow_mut() = Some(item);
            *self.ivars().menu.borrow_mut() = Some(menu);
            self.rebuild_menu();

            let timer = unsafe {
                NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                    1.0,
                    self,
                    sel!(onTick:),
                    None,
                    true,
                )
            };
            *self.ivars().timer.borrow_mut() = Some(timer);
        }
    }

    unsafe impl NSMenuDelegate for AppDelegate {
        #[unsafe(method(menuNeedsUpdate:))]
        fn menu_needs_update(&self, _menu: &NSMenu) {
            self.rebuild_menu();
        }
    }

    unsafe impl NSWindowDelegate for AppDelegate {
        #[unsafe(method(windowShouldClose:))]
        fn window_should_close(&self, sender: &NSWindow) -> bool {
            sender.orderOut(None);
            false
        }
    }

    impl AppDelegate {
        #[unsafe(method(onTick:))]
        fn on_tick(&self, _timer: &NSTimer) {
            let bridge = &self.ivars().bridge;
            if bridge.shutdown.swap(false, Ordering::AcqRel) {
                let app = NSApplication::sharedApplication(self.mtm());
                app.terminate(None);
                return;
            }
            if bridge.open_settings.swap(false, Ordering::AcqRel) {
                let target = bridge.open_profile.lock().ok().and_then(|mut g| g.take());
                self.show_settings_window(target.as_deref());
            }
            self.refresh_status_badge();
            self.refresh_window_status();
            let _ = bridge.needs_refresh.swap(false, Ordering::AcqRel);
        }

        #[unsafe(method(onMenuConnect:))]
        fn on_menu_connect(&self, _sender: Option<&AnyObject>) {
            let vpn = Arc::clone(&self.ivars().vpn);
            let bridge = Arc::clone(&self.ivars().bridge);
            let cfg = config::load_config().unwrap_or_default();
            let active = cfg.resolve_profile(None).ok().cloned();
            if let Some(prof) = active {
                if !keychain::has_password(&prof.id) {
                    self.show_settings_window(Some(&prof.id));
                    return;
                }
                let pid = prof.id.clone();
                std::thread::spawn(move || {
                    let _ = vpn.connect(Some(&pid), None, None);
                    bridge.request_refresh_direct();
                });
            } else {
                self.show_settings_window(None);
            }
        }

        #[unsafe(method(onMenuDisconnect:))]
        fn on_menu_disconnect(&self, _sender: Option<&AnyObject>) {
            let vpn = Arc::clone(&self.ivars().vpn);
            let bridge = Arc::clone(&self.ivars().bridge);
            std::thread::spawn(move || {
                vpn.disconnect();
                bridge.request_refresh_direct();
            });
        }

        #[unsafe(method(onSelectProfileMenu:))]
        fn on_select_profile_menu(&self, sender: &NSMenuItem) {
            let idx = sender.tag();
            if idx < 0 {
                return;
            }
            let Ok(mut cfg) = config::load_config() else {
                return;
            };
            let Some(prof) = cfg.profiles.get(idx as usize).cloned() else {
                return;
            };
            cfg.active_profile = prof.id.clone();
            let _ = config::save_config(&cfg);
            let was_connected = self.ivars().vpn.status().connected;
            if was_connected {
                if keychain::has_password(&prof.id) {
                    let vpn = Arc::clone(&self.ivars().vpn);
                    let bridge = Arc::clone(&self.ivars().bridge);
                    let pid = prof.id.clone();
                    std::thread::spawn(move || {
                        let _ = vpn.connect(Some(&pid), None, None);
                        bridge.request_refresh_direct();
                    });
                } else {
                    self.show_settings_window(Some(&prof.id));
                }
            }
            self.refresh_status_badge();
        }

        #[unsafe(method(onOpenSettings:))]
        fn on_open_settings(&self, _sender: Option<&AnyObject>) {
            self.show_settings_window(None);
        }

        #[unsafe(method(onOpenLogFile:))]
        fn on_open_log_file(&self, _sender: Option<&AnyObject>) {
            let log_p = config::log_path();
            if !log_p.exists() {
                if let Some(parent) = log_p.parent() {
                    let _ = config::ensure_private_dir(parent);
                }
                let _ = std::fs::write(&log_p, "");
            }
            let _ = Command::new("/usr/bin/open")
                .args(["-a", "TextEdit", &log_p.display().to_string()])
                .spawn();
        }

        #[unsafe(method(onQuit:))]
        fn on_quit(&self, _sender: Option<&AnyObject>) {
            self.ivars().vpn.disconnect();
            let _ = std::fs::remove_file(config::socket_path());
            let app = NSApplication::sharedApplication(self.mtm());
            app.terminate(None);
        }

        #[unsafe(method(onWindowProfileChanged:))]
        fn on_window_profile_changed(&self, _sender: Option<&AnyObject>) {
            let selected_id = {
                let w_ref = self.ivars().widgets.borrow();
                let Some(w) = w_ref.as_ref() else { return };
                let idx = w.profile_popup.indexOfSelectedItem();
                if idx < 0 {
                    return;
                }
                w.profile_ids.borrow().get(idx as usize).cloned()
            };
            if let Some(pid) = selected_id {
                self.load_profile_into_form(&pid);
            }
        }

        #[unsafe(method(onWindowAddProfile:))]
        fn on_window_add_profile(&self, _sender: Option<&AnyObject>) {
            let Ok(mut cfg) = config::load_config() else {
                return;
            };
            let mut idx = cfg.profiles.len() + 1;
            let mut new_id = format!("gateway-{idx}");
            while cfg.profiles.iter().any(|p| p.id == new_id) {
                idx += 1;
                new_id = format!("gateway-{idx}");
            }
            let prof = Profile {
                id: new_id.clone(),
                name: format!("新网关 {idx}"),
                protocol: "easyconnect".to_owned(),
                server: String::new(),
                port: 443,
                username: String::new(),
                remember_password: true,
                auto_connect: false,
                auto_reconnect: true,
                socks_port: config::DEFAULT_SOCKS_PORT,
                http_port: config::DEFAULT_HTTP_PORT,
                cert_sha256: None,
                aliases: vec![new_id.clone()],
            };
            cfg.upsert_profile(prof);
            cfg.active_profile = new_id.clone();
            let _ = config::save_config(&cfg);
            self.reload_window_profiles(Some(&new_id));
        }

        #[unsafe(method(onWindowDeleteProfile:))]
        fn on_window_delete_profile(&self, _sender: Option<&AnyObject>) {
            let pid = {
                let w_ref = self.ivars().widgets.borrow();
                let Some(w) = w_ref.as_ref() else { return };
                w.selected_profile_id.borrow().clone()
            };
            if pid.is_empty() {
                return;
            }
            let Ok(mut cfg) = config::load_config() else {
                return;
            };
            if cfg.profiles.len() <= 1 {
                self.set_window_status("至少保留一个网关配置");
                return;
            }
            cfg.remove_profile(&pid);
            let _ = keychain::delete_password(&pid);
            let _ = config::save_config(&cfg);
            let next = cfg.active_profile.clone();
            self.reload_window_profiles(Some(&next));
            self.set_window_status(&format!("已删除配置 {pid}"));
        }

        #[unsafe(method(onWindowSave:))]
        fn on_window_save(&self, _sender: Option<&AnyObject>) {
            match self.save_form_to_disk() {
                Ok((pid, saved_pw)) => {
                    self.reload_window_profiles(Some(&pid));
                    if saved_pw {
                        self.set_window_status("配置已保存，密码已加密存入 macOS 钥匙串");
                    } else {
                        self.set_window_status("配置已保存");
                    }
                }
                Err(e) => {
                    self.set_window_status(&format!("保存失败: {e}"));
                }
            }
        }

        #[unsafe(method(onWindowConnect:))]
        fn on_window_connect(&self, _sender: Option<&AnyObject>) {
            let (pid, one_time_pw, remember) = match self.read_form_and_save_for_connect() {
                Ok(v) => v,
                Err(e) => {
                    self.set_window_status(&format!("配置错误: {e}"));
                    return;
                }
            };
            self.set_window_status("正在连接网关…");
            let vpn = Arc::clone(&self.ivars().vpn);
            let bridge = Arc::clone(&self.ivars().bridge);
            std::thread::spawn(move || {
                let _ = vpn.connect(Some(&pid), one_time_pw, Some(remember));
                bridge.request_refresh_direct();
            });
        }

        #[unsafe(method(onWindowDisconnect:))]
        fn on_window_disconnect(&self, _sender: Option<&AnyObject>) {
            self.set_window_status("正在断开…");
            let vpn = Arc::clone(&self.ivars().vpn);
            let bridge = Arc::clone(&self.ivars().bridge);
            std::thread::spawn(move || {
                vpn.disconnect();
                bridge.request_refresh_direct();
            });
        }
    }
);

fn apply_status_bar_icon(
    item: &NSStatusItem,
    mtm: MainThreadMarker,
    phase: VpnPhase,
    tooltip: &str,
) {
    let Some(btn) = item.button(mtm) else {
        return;
    };
    let (symbol_name, fallback_title) = match phase {
        VpnPhase::Connected => ("lock.shield.fill", "AW ●"),
        VpnPhase::Connecting | VpnPhase::Reconnecting => ("arrow.triangle.2.circlepath", "AW ◐"),
        VpnPhase::Error => ("exclamationmark.shield", "AW !"),
        VpnPhase::Disconnected => ("lock.shield", "AW ○"),
    };
    if let Some(img) = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(symbol_name),
        Some(&NSString::from_str("Arcway")),
    ) {
        img.setTemplate(true);
        btn.setImage(Some(&img));
        btn.setTitle(&NSString::from_str(""));
    } else {
        btn.setImage(None);
        btn.setTitle(&NSString::from_str(fallback_title));
    }
    btn.setToolTip(Some(&NSString::from_str(tooltip)));
}

impl AppDelegate {
    fn new(mtm: MainThreadMarker, vpn: Arc<VpnManager>, bridge: Arc<UiBridge>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(DelegateIvars {
            vpn,
            bridge,
            status_item: RefCell::new(None),
            menu: RefCell::new(None),
            timer: RefCell::new(None),
            widgets: RefCell::new(None),
            last_badge_key: RefCell::new(String::new()),
            last_log_count: Cell::new(0),
        });
        unsafe { msg_send![super(this), init] }
    }

    fn refresh_status_badge(&self) {
        let st = self.ivars().vpn.status();
        let (key, tip) = match st.phase {
            VpnPhase::Connected => (
                "connected".to_owned(),
                format!(
                    "Arcway（弧渡）已连接 {} (IP: {}, 规则: {} 条)",
                    st.server.as_deref().unwrap_or(""),
                    st.assigned_ip.as_deref().unwrap_or("-"),
                    st.authorized_routes,
                ),
            ),
            VpnPhase::Connecting | VpnPhase::Reconnecting => (
                "connecting".to_owned(),
                "Arcway（弧渡）正在连接…".to_owned(),
            ),
            VpnPhase::Error => (
                "error".to_owned(),
                format!(
                    "Arcway（弧渡）连接异常: {}",
                    st.last_error.as_deref().unwrap_or("未知错误")
                ),
            ),
            VpnPhase::Disconnected => ("disconnected".to_owned(), "Arcway（弧渡）未连接".to_owned()),
        };
        let mut prev = self.ivars().last_badge_key.borrow_mut();
        if *prev != key {
            *prev = key;
            if let Some(item) = self.ivars().status_item.borrow().as_ref() {
                apply_status_bar_icon(item, self.mtm(), st.phase, &tip);
            }
        }
    }

    fn rebuild_menu(&self) {
        let mtm = self.mtm();
        let menu_ref = self.ivars().menu.borrow();
        let Some(menu) = menu_ref.as_ref() else {
            return;
        };
        menu.removeAllItems();

        let st = self.ivars().vpn.status();
        let cfg = config::load_config().unwrap_or_default();

        let header = match st.phase {
            VpnPhase::Connected => format!(
                "● 已连接 · {}",
                st.profile_name
                    .as_deref()
                    .or(st.server.as_deref())
                    .unwrap_or("VPN")
            ),
            VpnPhase::Connecting => "◐ 正在连接…".to_owned(),
            VpnPhase::Reconnecting => "◐ 正在自动重连…".to_owned(),
            VpnPhase::Error => format!(
                "! 连接失败: {}",
                truncate_chars(st.last_error.as_deref().unwrap_or("错误"), 38)
            ),
            VpnPhase::Disconnected => "○ 未连接".to_owned(),
        };
        menu.addItem(&make_info_item(mtm, &header));

        let sub_info = if st.connected {
            format!(
                "IP: {} · 路由 {} 条 · SOCKS5 :{} / HTTP :{}",
                st.assigned_ip.as_deref().unwrap_or("-"),
                st.authorized_routes,
                st.socks5_endpoint.rsplit(':').next().unwrap_or("1080"),
                st.http_endpoint.rsplit(':').next().unwrap_or("1081"),
            )
        } else {
            "Arcway（弧渡）· 纯 Rust 原生 ARM64".to_owned()
        };
        menu.addItem(&make_info_item(mtm, &sub_info));
        menu.addItem(&NSMenuItem::separatorItem(mtm));

        if st.connected || matches!(st.phase, VpnPhase::Connecting | VpnPhase::Reconnecting) {
            menu.addItem(&make_action_item(
                mtm,
                "断开连接",
                self,
                sel!(onMenuDisconnect:),
            ));
        } else {
            let label = cfg
                .resolve_profile(None)
                .map(|p| format!("连接 {}", p.name))
                .unwrap_or_else(|_| "连接当前网关".to_owned());
            menu.addItem(&make_action_item(
                mtm,
                &label,
                self,
                sel!(onMenuConnect:),
            ));
        }

        let switch_item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str("切换网关"),
                None,
                &NSString::from_str(""),
            )
        };
        let sub = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("切换网关"));
        sub.setAutoenablesItems(false);
        for (i, p) in cfg.profiles.iter().enumerate() {
            let has_pw = keychain::has_password(&p.id);
            let title = if has_pw {
                format!("{} [已记住密码]", p.display_label())
            } else {
                p.display_label()
            };
            let mi = make_action_item(mtm, &title, self, sel!(onSelectProfileMenu:));
            mi.setTag(i as isize);
            if p.id == cfg.active_profile {
                mi.setState(NSControlStateValueOn);
            }
            sub.addItem(&mi);
        }
        switch_item.setSubmenu(Some(&sub));
        menu.addItem(&switch_item);

        menu.addItem(&NSMenuItem::separatorItem(mtm));
        menu.addItem(&make_action_item(
            mtm,
            "登录与网关设置…",
            self,
            sel!(onOpenSettings:),
        ));
        menu.addItem(&make_action_item(
            mtm,
            "打开日志文件",
            self,
            sel!(onOpenLogFile:),
        ));
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        menu.addItem(&make_action_item(mtm, "退出 Arcway", self, sel!(onQuit:)));
    }

    fn ensure_settings_window(&self) {
        if self.ivars().widgets.borrow().is_some() {
            return;
        }
        let mtm = self.mtm();
        let w = 520.0_f64;
        let h = 560.0_f64;
        let window = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                NSWindow::alloc(mtm),
                NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(w, h)),
                NSWindowStyleMask::Titled
                    | NSWindowStyleMask::Closable
                    | NSWindowStyleMask::Miniaturizable,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        unsafe { window.setReleasedWhenClosed(false) };
        window.setTitle(&NSString::from_str("Arcway（弧渡）— 极简纯 Rust 网关客户端"));
        window.center();
        window.setDelegate(Some(ProtocolObject::from_ref(self)));

        let content = window.contentView().expect("window contentView");

        let lbl_prof = make_label(mtm, "网关配置", 20.0, 515.0, 80.0, 22.0);
        let profile_popup = NSPopUpButton::initWithFrame_pullsDown(
            NSPopUpButton::alloc(mtm),
            NSRect::new(NSPoint::new(108.0, 512.0), NSSize::new(262.0, 26.0)),
            false,
        );
        unsafe {
            profile_popup.setTarget(Some(self));
            profile_popup.setAction(Some(sel!(onWindowProfileChanged:)));
        }
        let add_btn = make_button(
            mtm,
            "新增",
            378.0,
            511.0,
            58.0,
            28.0,
            self,
            sel!(onWindowAddProfile:),
        );
        let del_btn = make_button(
            mtm,
            "删除",
            442.0,
            511.0,
            58.0,
            28.0,
            self,
            sel!(onWindowDeleteProfile:),
        );

        let lbl_name = make_label(mtm, "配置名称", 20.0, 476.0, 80.0, 22.0);
        let name_field = make_text_field(mtm, "", 108.0, 474.0, 392.0, 24.0);

        let lbl_srv = make_label(mtm, "网关地址", 20.0, 440.0, 80.0, 22.0);
        let server_field = make_text_field(
            mtm,
            "例如 vpn.example.com 或 203.0.113.10",
            108.0,
            438.0,
            282.0,
            24.0,
        );
        let lbl_port = make_label(mtm, "端口", 398.0, 440.0, 34.0, 22.0);
        let port_field = make_text_field(mtm, "443", 434.0, 438.0, 66.0, 24.0);

        let lbl_user = make_label(mtm, "登录账号", 20.0, 404.0, 80.0, 22.0);
        let username_field = make_text_field(mtm, "用户名", 108.0, 402.0, 392.0, 24.0);

        let lbl_pass = make_label(mtm, "登录密码", 20.0, 368.0, 80.0, 22.0);
        let password_field = NSSecureTextField::initWithFrame(
            NSSecureTextField::alloc(mtm),
            NSRect::new(NSPoint::new(108.0, 366.0), NSSize::new(392.0, 24.0)),
        );
        password_field.setPlaceholderString(Some(&NSString::from_str(
            "输入密码（勾选下方记住后安全存入钥匙串）",
        )));

        let lbl_proxy = make_label(mtm, "本地代理", 20.0, 332.0, 80.0, 22.0);
        let lbl_socks = make_label(mtm, "SOCKS5 127.0.0.1:", 108.0, 332.0, 126.0, 22.0);
        let socks_field = make_text_field(mtm, "1080", 236.0, 330.0, 62.0, 24.0);
        let lbl_http = make_label(mtm, "HTTP 127.0.0.1:", 314.0, 332.0, 114.0, 22.0);
        let http_field = make_text_field(mtm, "1081", 430.0, 330.0, 70.0, 24.0);

        let remember_check = make_checkbox(
            mtm,
            "记住账号密码（安全存入 macOS 钥匙串，不受服务端禁用限制）",
            108.0,
            294.0,
            392.0,
            22.0,
        );
        let auto_connect_check =
            make_checkbox(mtm, "启动时自动连接当前网关", 108.0, 268.0, 200.0, 22.0);
        let auto_reconnect_check = make_checkbox(mtm, "断线自动重连", 320.0, 268.0, 160.0, 22.0);

        let save_btn = make_button(
            mtm,
            "保存配置",
            108.0,
            226.0,
            110.0,
            30.0,
            self,
            sel!(onWindowSave:),
        );
        let connect_btn = make_button(
            mtm,
            "连接 VPN",
            230.0,
            226.0,
            125.0,
            30.0,
            self,
            sel!(onWindowConnect:),
        );
        let disconnect_btn = make_button(
            mtm,
            "断开连接",
            367.0,
            226.0,
            110.0,
            30.0,
            self,
            sel!(onWindowDisconnect:),
        );

        let status_label = make_label(
            mtm,
            "状态：未连接（纯代理模式，不篡改系统代理或外部路由）",
            20.0,
            192.0,
            480.0,
            22.0,
        );
        status_label.setTextColor(Some(&NSColor::secondaryLabelColor()));

        let scroll = NSScrollView::initWithFrame(
            NSScrollView::alloc(mtm),
            NSRect::new(NSPoint::new(20.0, 18.0), NSSize::new(480.0, 166.0)),
        );
        scroll.setHasVerticalScroller(true);
        let log_view = NSTextView::initWithFrame(
            NSTextView::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(465.0, 166.0)),
        );
        log_view.setEditable(false);
        log_view.setFont(Some(&NSFont::monospacedSystemFontOfSize_weight(11.0, 0.0)));
        scroll.setDocumentView(Some(&log_view));

        content.addSubview(&lbl_prof);
        content.addSubview(&profile_popup);
        content.addSubview(&add_btn);
        content.addSubview(&del_btn);
        content.addSubview(&lbl_name);
        content.addSubview(&name_field);
        content.addSubview(&lbl_srv);
        content.addSubview(&server_field);
        content.addSubview(&lbl_port);
        content.addSubview(&port_field);
        content.addSubview(&lbl_user);
        content.addSubview(&username_field);
        content.addSubview(&lbl_pass);
        content.addSubview(&password_field);
        content.addSubview(&lbl_proxy);
        content.addSubview(&lbl_socks);
        content.addSubview(&socks_field);
        content.addSubview(&lbl_http);
        content.addSubview(&http_field);
        content.addSubview(&remember_check);
        content.addSubview(&auto_connect_check);
        content.addSubview(&auto_reconnect_check);
        content.addSubview(&save_btn);
        content.addSubview(&connect_btn);
        content.addSubview(&disconnect_btn);
        content.addSubview(&status_label);
        content.addSubview(&scroll);

        *self.ivars().widgets.borrow_mut() = Some(SettingsWindowWidgets {
            window,
            profile_popup,
            name_field,
            server_field,
            port_field,
            username_field,
            password_field,
            socks_field,
            http_field,
            remember_check,
            auto_connect_check,
            auto_reconnect_check,
            connect_btn,
            disconnect_btn,
            status_label,
            log_view,
            profile_ids: RefCell::new(Vec::new()),
            selected_profile_id: RefCell::new(String::new()),
        });
    }

    fn show_settings_window(&self, profile_query: Option<&str>) {
        self.ensure_settings_window();
        self.reload_window_profiles(profile_query);
        self.refresh_window_status();
        if let Some(w) = self.ivars().widgets.borrow().as_ref() {
            w.window.makeKeyAndOrderFront(None);
            let app = NSApplication::sharedApplication(self.mtm());
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
        }
    }

    fn reload_window_profiles(&self, preferred: Option<&str>) {
        let cfg = config::load_config().unwrap_or_default();
        let target_id = cfg
            .resolve_profile(preferred)
            .map(|p| p.id.clone())
            .unwrap_or_else(|_| cfg.active_profile.clone());

        {
            let w_ref = self.ivars().widgets.borrow();
            let Some(w) = w_ref.as_ref() else { return };
            w.profile_popup.removeAllItems();
            let mut ids = Vec::with_capacity(cfg.profiles.len());
            let mut select_idx: isize = 0;
            for (i, p) in cfg.profiles.iter().enumerate() {
                w.profile_popup
                    .addItemWithTitle(&NSString::from_str(&p.display_label()));
                ids.push(p.id.clone());
                if p.id == target_id {
                    select_idx = i as isize;
                }
            }
            if !ids.is_empty() {
                w.profile_popup.selectItemAtIndex(select_idx);
            }
            *w.profile_ids.borrow_mut() = ids;
        }
        if !target_id.is_empty() {
            self.load_profile_into_form(&target_id);
        }
    }

    fn load_profile_into_form(&self, profile_id: &str) {
        let Ok(cfg) = config::load_config() else {
            return;
        };
        let Some(p) = cfg.profiles.iter().find(|x| x.id == profile_id) else {
            return;
        };
        let w_ref = self.ivars().widgets.borrow();
        let Some(w) = w_ref.as_ref() else { return };
        *w.selected_profile_id.borrow_mut() = p.id.clone();
        w.name_field.setStringValue(&NSString::from_str(&p.name));
        w.server_field
            .setStringValue(&NSString::from_str(&p.server));
        w.port_field
            .setStringValue(&NSString::from_str(&p.port.to_string()));
        w.username_field
            .setStringValue(&NSString::from_str(&p.username));
        w.password_field.setStringValue(&NSString::from_str(""));
        if keychain::has_password(&p.id) {
            w.password_field
                .setPlaceholderString(Some(&NSString::from_str(
                    "已安全保存在 macOS 钥匙串（留空保持原密码，输入新值可更新）",
                )));
        } else {
            w.password_field
                .setPlaceholderString(Some(&NSString::from_str(
                    "尚未保存密码，请输入密码并勾选下方“记住账号密码”",
                )));
        }
        w.socks_field
            .setStringValue(&NSString::from_str(&p.socks_port.to_string()));
        w.http_field
            .setStringValue(&NSString::from_str(&p.http_port.to_string()));
        w.remember_check.setState(if p.remember_password {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
        w.auto_connect_check.setState(if p.auto_connect {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
        w.auto_reconnect_check.setState(if p.auto_reconnect {
            NSControlStateValueOn
        } else {
            NSControlStateValueOff
        });
    }

    fn collect_form_profile(&self) -> Result<(Profile, Option<Zeroizing<String>>)> {
        let w_ref = self.ivars().widgets.borrow();
        let w = w_ref
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("settings window not initialized"))?;
        let id = w.selected_profile_id.borrow().clone();
        let id = if id.is_empty() {
            "default".to_owned()
        } else {
            id
        };
        let name = w.name_field.stringValue().to_string().trim().to_owned();
        let server = w.server_field.stringValue().to_string().trim().to_owned();
        if server.is_empty() {
            anyhow::bail!("网关地址不能为空");
        }
        let port: u16 = w
            .port_field
            .stringValue()
            .to_string()
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("端口必须是 1-65535 的数字"))?;
        let username = w.username_field.stringValue().to_string().trim().to_owned();
        let raw_pw = Zeroizing::new(w.password_field.stringValue().to_string());
        let password = if raw_pw.is_empty() { None } else { Some(raw_pw) };
        let socks_port: u16 = w
            .socks_field
            .stringValue()
            .to_string()
            .trim()
            .parse()
            .unwrap_or(config::DEFAULT_SOCKS_PORT);
        let http_port: u16 = w
            .http_field
            .stringValue()
            .to_string()
            .trim()
            .parse()
            .unwrap_or(config::DEFAULT_HTTP_PORT);
        let remember_password = w.remember_check.state() == NSControlStateValueOn;
        let auto_connect = w.auto_connect_check.state() == NSControlStateValueOn;
        let auto_reconnect = w.auto_reconnect_check.state() == NSControlStateValueOn;

        let cfg = config::load_config().unwrap_or_default();
        let existing = cfg.profiles.iter().find(|p| p.id == id);
        let cert_sha256 = existing.and_then(|e| {
            if e.server == server && e.port == port {
                e.cert_sha256.clone()
            } else {
                None
            }
        });
        let aliases = existing
            .map(|e| e.aliases.clone())
            .unwrap_or_else(|| vec![id.clone(), server.clone()]);

        let prof = Profile {
            id,
            name: if name.is_empty() {
                format!("{server}:{port}")
            } else {
                name
            },
            protocol: "easyconnect".to_owned(),
            server,
            port,
            username,
            remember_password,
            auto_connect,
            auto_reconnect,
            socks_port,
            http_port,
            cert_sha256,
            aliases,
        };
        Ok((prof, password))
    }

    fn save_form_to_disk(&self) -> Result<(String, bool)> {
        let (prof, maybe_pw) = self.collect_form_profile()?;
        let mut cfg = config::load_config()?;
        let pid = prof.id.clone();
        let mut saved_pw = false;
        if prof.remember_password {
            if let Some(pw) = maybe_pw {
                keychain::set_password(&pid, pw.as_str())?;
                saved_pw = true;
            }
        } else {
            keychain::delete_password(&pid)?;
        }
        cfg.upsert_profile(prof);
        cfg.active_profile = pid.clone();
        config::save_config(&cfg)?;
        Ok((pid, saved_pw))
    }

    fn read_form_and_save_for_connect(&self) -> Result<(String, Option<Zeroizing<String>>, bool)> {
        let (prof, maybe_pw) = self.collect_form_profile()?;
        let remember = prof.remember_password;
        let pid = prof.id.clone();
        let mut cfg = config::load_config()?;
        if remember {
            if let Some(pw) = &maybe_pw {
                keychain::set_password(&pid, pw.as_str())?;
            }
        } else {
            keychain::delete_password(&pid)?;
        }
        cfg.upsert_profile(prof);
        cfg.active_profile = pid.clone();
        config::save_config(&cfg)?;
        Ok((pid, maybe_pw, remember))
    }

    fn set_window_status(&self, msg: &str) {
        if let Some(w) = self.ivars().widgets.borrow().as_ref() {
            w.status_label.setStringValue(&NSString::from_str(msg));
        }
    }

    fn refresh_window_status(&self) {
        let w_ref = self.ivars().widgets.borrow();
        let Some(w) = w_ref.as_ref() else { return };
        if !w.window.isVisible() {
            return;
        }
        let st = self.ivars().vpn.status();
        let summary = match st.phase {
            VpnPhase::Connected => format!(
                "● 已连接 {} · IP {} · 规则 {} 条 · SOCKS5 :{} / HTTP :{}",
                st.server.as_deref().unwrap_or(""),
                st.assigned_ip.as_deref().unwrap_or("-"),
                st.authorized_routes,
                st.socks5_endpoint.rsplit(':').next().unwrap_or("1080"),
                st.http_endpoint.rsplit(':').next().unwrap_or("1081"),
            ),
            VpnPhase::Connecting => "◐ 正在连接网关并建立 L3VPN 隧道…".to_owned(),
            VpnPhase::Reconnecting => "◐ 检测到断线，正在自动重连…".to_owned(),
            VpnPhase::Error => format!(
                "! 连接失败: {}",
                st.last_error.as_deref().unwrap_or("未知错误")
            ),
            VpnPhase::Disconnected => "○ 未连接 · Arcway 纯 Rust 引擎就绪".to_owned(),
        };
        w.status_label.setStringValue(&NSString::from_str(&summary));
        w.connect_btn
            .setEnabled(!st.connected && st.phase != VpnPhase::Connecting);
        w.disconnect_btn.setEnabled(
            st.connected || matches!(st.phase, VpnPhase::Connecting | VpnPhase::Reconnecting),
        );

        let logs = self.ivars().vpn.logs(40);
        if logs.len() != self.ivars().last_log_count.get() || !logs.is_empty() {
            self.ivars().last_log_count.set(logs.len());
            let joined = logs.join("\n");
            w.log_view.setString(&NSString::from_str(&joined));
        }
    }
}

fn make_info_item(mtm: MainThreadMarker, title: &str) -> Retained<NSMenuItem> {
    let item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(title),
            None,
            &NSString::from_str(""),
        )
    };
    item.setEnabled(false);
    item
}

fn make_action_item(
    mtm: MainThreadMarker,
    title: &str,
    target: &AppDelegate,
    action: objc2::runtime::Sel,
) -> Retained<NSMenuItem> {
    let item = unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(title),
            Some(action),
            &NSString::from_str(""),
        )
    };
    unsafe { item.setTarget(Some(target)) };
    item.setEnabled(true);
    item
}

fn make_label(
    mtm: MainThreadMarker,
    text: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> Retained<NSTextField> {
    let f = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    f.setFrame(NSRect::new(NSPoint::new(x, y), NSSize::new(w, h)));
    f
}

fn make_text_field(
    mtm: MainThreadMarker,
    placeholder: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> Retained<NSTextField> {
    let f = NSTextField::initWithFrame(
        NSTextField::alloc(mtm),
        NSRect::new(NSPoint::new(x, y), NSSize::new(w, h)),
    );
    if !placeholder.is_empty() {
        f.setPlaceholderString(Some(&NSString::from_str(placeholder)));
    }
    f
}

fn make_checkbox(
    mtm: MainThreadMarker,
    title: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
) -> Retained<NSButton> {
    let btn = NSButton::initWithFrame(
        NSButton::alloc(mtm),
        NSRect::new(NSPoint::new(x, y), NSSize::new(w, h)),
    );
    btn.setButtonType(NSButtonType::Switch);
    btn.setTitle(&NSString::from_str(title));
    btn
}

fn make_button(
    mtm: MainThreadMarker,
    title: &str,
    x: f64,
    y: f64,
    w: f64,
    h: f64,
    target: &AppDelegate,
    action: objc2::runtime::Sel,
) -> Retained<NSButton> {
    let btn = NSButton::initWithFrame(
        NSButton::alloc(mtm),
        NSRect::new(NSPoint::new(x, y), NSSize::new(w, h)),
    );
    btn.setTitle(&NSString::from_str(title));
    btn.setBezelStyle(NSBezelStyle::Push);
    unsafe {
        btn.setTarget(Some(target));
        btn.setAction(Some(action));
    }
    btn
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push('…');
    }
    out
}

pub fn run_macos_menubar(vpn: Arc<VpnManager>, bridge: Arc<UiBridge>) -> Result<()> {
    let mtm = MainThreadMarker::new()
        .ok_or_else(|| anyhow::anyhow!("macOS UI must run on the main thread"))?;
    let app = NSApplication::sharedApplication(mtm);
    let delegate = AppDelegate::new(mtm, vpn, bridge);
    app.setDelegate(Some(ProtocolObject::from_ref(&*delegate)));
    app.run();
    Ok(())
}
