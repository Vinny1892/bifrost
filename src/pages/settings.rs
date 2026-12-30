//! Account and server settings.
//!
//! * Every signed-in user: change own password.
//! * Admins: manage users (create, delete, reset password, quota) and the
//!   runtime storage defaults. Other server settings are read-only here —
//!   they come from `hermes.toml` / environment variables. Credentials are
//!   never shown or stored in the database.
//!
//! The server enforces all of this; hiding sections is only UX.

use std::collections::HashMap;

use dioxus::prelude::*;

use crate::api::{
    change_password, create_user, delete_user, get_app_config, get_session_user, list_users,
    reset_user_password, set_app_config, set_user_quota,
};
use crate::models::Role;

// Config key constants (mirrors server::config::keys — duplicated here to
// avoid importing server-only code into the WASM build)
mod keys {
    pub const STORAGE_DEFAULT_QUOTA: &str = "storage.default_quota";
    pub const STORAGE_DEFAULT_LOCAL_RATIO: &str = "storage.default_local_ratio";
    pub const SERVER_BASE_URL: &str = "server.base_url";
    pub const SERVER_LOG: &str = "server.log";
    pub const STORAGE_LOCAL_PATH: &str = "storage.local.path";
    pub const STORAGE_S3_BUCKET: &str = "storage.s3.bucket";
    pub const STORAGE_S3_REGION: &str = "storage.s3.region";
    pub const STORAGE_S3_ENDPOINT: &str = "storage.s3.endpoint";
}

// ── Quota helpers (client-side, no server deps) ───────────────────────────────

/// Parse a human-readable quota string → bytes. Returns `None` for unlimited.
fn parse_quota_bytes(s: &str) -> Option<u64> {
    let s = s.trim();
    if s == "0" || s.eq_ignore_ascii_case("unlimited") {
        return None;
    }
    let split = s.chars().position(|c| c.is_alphabetic()).unwrap_or(s.len());
    let n: u64 = s[..split].parse().ok()?;
    let mult: u64 = match s[split..].to_ascii_uppercase().as_str() {
        "" | "B"      => 1,
        "KB" | "K"    => 1_024,
        "MB" | "M"    => 1_024 * 1_024,
        "GB" | "G"    => 1_024 * 1_024 * 1_024,
        "TB" | "T"    => 1_024 * 1_024 * 1_024 * 1_024,
        _             => return None,
    };
    Some(n * mult)
}

fn format_bytes(b: u64) -> String {
    const TB: u64 = 1_024 * 1_024 * 1_024 * 1_024;
    const GB: u64 = 1_024 * 1_024 * 1_024;
    const MB: u64 = 1_024 * 1_024;
    const KB: u64 = 1_024;
    if b == 0                { "0 B".to_owned() }
    else if b.is_multiple_of(TB) { format!("{} TB", b / TB) }
    else if b.is_multiple_of(GB) { format!("{} GB", b / GB) }
    else if b.is_multiple_of(MB) { format!("{} MB", b / MB) }
    else if b.is_multiple_of(KB) { format!("{} KB", b / KB) }
    else if b >= TB          { format!("{:.2} TB", b as f64 / TB as f64) }
    else if b >= GB          { format!("{:.2} GB", b as f64 / GB as f64) }
    else if b >= MB          { format!("{:.2} MB", b as f64 / MB as f64) }
    else if b >= KB          { format!("{:.2} KB", b as f64 / KB as f64) }
    else                     { format!("{} B", b) }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    // parse_quota_bytes
    #[test]
    fn parse_quota_unlimited() {
        assert_eq!(parse_quota_bytes("0"), None);
        assert_eq!(parse_quota_bytes("unlimited"), None);
        assert_eq!(parse_quota_bytes("UNLIMITED"), None);
    }

    #[test]
    fn parse_quota_sizes() {
        assert_eq!(parse_quota_bytes("1GB"), Some(1_073_741_824));
        assert_eq!(parse_quota_bytes("500MB"), Some(524_288_000));
        assert_eq!(
            parse_quota_bytes("2TB"),
            Some(2 * 1_024 * 1_024 * 1_024 * 1_024),
        );
    }

    #[test]
    fn parse_quota_invalid_returns_none() {
        assert_eq!(parse_quota_bytes("abc"), None);
        assert_eq!(parse_quota_bytes("100PB"), None);
        assert_eq!(parse_quota_bytes(""), None);
    }

    // format_bytes
    #[test]
    fn format_exact_powers() {
        assert_eq!(format_bytes(1_024), "1 KB");
        assert_eq!(format_bytes(1_024 * 1_024), "1 MB");
        assert_eq!(format_bytes(1_024 * 1_024 * 1_024), "1 GB");
        assert_eq!(format_bytes(1_024u64 * 1_024 * 1_024 * 1_024), "1 TB");
    }

    #[test]
    fn format_zero() {
        assert_eq!(format_bytes(0), "0 B");
    }

    #[test]
    fn format_fractional_gb() {
        // Value >= 1 GB but not divisible by GB/MB/KB → "X.XX GB"
        let b = 1_073_741_824u64 + 1; // 1 GB + 1 byte
        let s = format_bytes(b);
        assert!(s.ends_with("GB"), "expected GB suffix, got: {s}");
    }

    #[test]
    fn format_exact_multiples_prefer_larger_unit() {
        // 2 GB should not be shown as MB
        assert_eq!(format_bytes(2 * 1_024 * 1_024 * 1_024), "2 GB");
    }
}

// ── Field metadata ────────────────────────────────────────────────────────────

struct FieldMeta {
    label: &'static str,
    hint: &'static str,
    secret: bool,
    suffix: &'static str,
}

fn field_meta(key: &str) -> FieldMeta {
    match key {
        keys::STORAGE_DEFAULT_QUOTA => FieldMeta {
            label: "Default quota",
            hint: "e.g. 1GB, 500MB, 2TB, unlimited",
            secret: false,
            suffix: "",
        },
        keys::STORAGE_DEFAULT_LOCAL_RATIO => FieldMeta {
            label: "Local ratio (0–100)",
            hint: "",
            secret: false,
            suffix: "\u{2009}%",
        },
        keys::SERVER_BASE_URL => FieldMeta {
            label: "Base URL",
            hint: "",
            secret: false,
            suffix: "",
        },
        keys::SERVER_LOG => FieldMeta {
            label: "Log level",
            hint: "",
            secret: false,
            suffix: "",
        },
        keys::STORAGE_LOCAL_PATH => FieldMeta {
            label: "Upload directory",
            hint: "",
            secret: false,
            suffix: "",
        },
        keys::STORAGE_S3_BUCKET => FieldMeta { label: "Bucket", hint: "", secret: false, suffix: "" },
        keys::STORAGE_S3_REGION => FieldMeta { label: "Region", hint: "", secret: false, suffix: "" },
        keys::STORAGE_S3_ENDPOINT => FieldMeta { label: "Endpoint", hint: "", secret: false, suffix: "" },
        _ => FieldMeta { label: "unknown", hint: "", secret: false, suffix: "" },
    }
}

// ── Section definitions ───────────────────────────────────────────────────────

struct Section {
    title: &'static str,
    keys: &'static [&'static str],
    /// True = editable in the UI. False = read-only, changed via TOML/env.
    editable: bool,
}

const SECTIONS: &[Section] = &[
    Section {
        title: "Storage Defaults",
        keys: &[keys::STORAGE_DEFAULT_QUOTA, keys::STORAGE_DEFAULT_LOCAL_RATIO],
        editable: true,
    },
    Section {
        title: "Server",
        keys: &[keys::SERVER_BASE_URL, keys::SERVER_LOG],
        editable: false,
    },
    Section {
        title: "Local Backend",
        keys: &[keys::STORAGE_LOCAL_PATH],
        editable: false,
    },
    Section {
        title: "S3 / R2 Backend",
        keys: &[
            keys::STORAGE_S3_BUCKET,
            keys::STORAGE_S3_REGION,
            keys::STORAGE_S3_ENDPOINT,
        ],
        editable: false,
    },
];

// ── Page ──────────────────────────────────────────────────────────────────────

#[component]
pub fn Settings() -> Element {
    let me = use_resource(get_session_user);
    let is_admin = matches!(me.read().as_ref(), Some(Ok(u)) if u.role == Role::Admin);

    rsx! {
        div { class: "page-wrapper",
            div { class: "max-w-2xl mx-auto px-4 py-10 flex flex-col gap-8",
                div { class: "flex flex-col gap-1",
                    div { class: "flex items-center gap-[0.55rem] mb-1",
                        span { class: "w-[6px] h-[6px] rounded-full bg-[var(--accent)] shadow-[0_0_8px_var(--accent)] shrink-0" }
                        span { class: "text-[0.7rem] tracking-[0.2em] uppercase text-[var(--text-muted)]",
                            if is_admin { "ADMIN PANEL" } else { "ACCOUNT" }
                        }
                    }
                    h1 { class: "text-[1.4rem] font-medium tracking-[0.08em] text-[var(--text-bright)]",
                        if is_admin { "SETTINGS" } else { "YOUR ACCOUNT" }
                    }
                    if let Some(Ok(u)) = me.read().as_ref() {
                        span { class: "text-[0.8rem] text-[var(--text-muted)]", "{u.email}" }
                    }
                }

                AccountSection {}

                if is_admin {
                    UsersSection {}
                    ServerConfigSections {}
                }
            }
        }
    }
}

// ── Shared bits ───────────────────────────────────────────────────────────────

const CARD: &str = "bg-[var(--surface)] border border-[var(--border)] rounded-lg p-6 flex flex-col gap-5 hover:border-[var(--border-lit)] transition-colors";
const H2: &str = "text-[0.82rem] font-medium tracking-[0.18em] uppercase text-[var(--text-bright)]";
const INPUT: &str = "w-full bg-[var(--surface-2)] border border-[var(--border)] rounded text-[var(--text)] font-[var(--font)] text-[0.85rem] px-3 py-[0.55rem] outline-none focus:border-[var(--accent)] focus:shadow-[0_0_0_2px_var(--accent-dim)] transition-all";
const BTN: &str = "bg-[var(--accent-dim)] border border-[var(--accent)] text-[var(--accent)] font-medium text-[0.72rem] tracking-[0.15em] uppercase px-4 py-[0.4rem] rounded cursor-pointer hover:bg-[rgba(110,114,251,0.2)] transition-all disabled:opacity-50";
const BTN_DANGER: &str = "border border-[var(--error)] text-[var(--error)] text-[0.68rem] tracking-[0.12em] uppercase px-3 py-[0.3rem] rounded cursor-pointer hover:bg-[var(--error-dim)] transition-all";
const LABEL: &str = "text-[0.7rem] font-medium tracking-[0.18em] uppercase text-[var(--text-muted)]";

/// Strips the transport prefixes from a server-function error.
fn clean_err(e: impl std::fmt::Display) -> String {
    let raw = e.to_string();
    raw.strip_prefix("error running server function: ")
        .or_else(|| raw.strip_prefix("ServerFnError: "))
        .unwrap_or(&raw)
        .trim_end_matches(" (details: None)")
        .to_owned()
}

#[component]
fn Status(state: Option<Result<String, String>>) -> Element {
    rsx! {
        div { class: "text-[0.75rem]", role: "status",
            match state {
                Some(Ok(msg)) => rsx! { span { class: "text-[var(--accent)]", "✓ {msg}" } },
                Some(Err(msg)) => rsx! { span { class: "text-[var(--error)]", "{msg}" } },
                None => rsx! { span {} },
            }
        }
    }
}

// ── Account: change own password ──────────────────────────────────────────────

#[component]
fn AccountSection() -> Element {
    let mut current = use_signal(String::new);
    let mut new = use_signal(String::new);
    let mut confirm = use_signal(String::new);
    let mut state = use_signal(|| Option::<Result<String, String>>::None);

    let submit = move |evt: Event<FormData>| {
        evt.prevent_default();
        let (c, n, k) = (current.read().clone(), new.read().clone(), confirm.read().clone());
        if n != k {
            state.set(Some(Err("new passwords do not match".into())));
            return;
        }
        spawn(async move {
            match change_password(c, n).await {
                Ok(()) => {
                    current.set(String::new());
                    new.set(String::new());
                    confirm.set(String::new());
                    state.set(Some(Ok("Password changed — other sessions were signed out".into())));
                }
                Err(e) => state.set(Some(Err(clean_err(e)))),
            }
        });
    };

    rsx! {
        form { class: CARD, onsubmit: submit,
            h2 { class: H2, "Change password" }
            div { class: "flex flex-col gap-[0.45rem]",
                label { class: LABEL, r#for: "pw-current", "Current password" }
                input { id: "pw-current", class: INPUT, r#type: "password", autocomplete: "current-password",
                    value: "{current}", oninput: move |e| current.set(e.value()) }
            }
            div { class: "flex flex-col gap-[0.45rem]",
                label { class: LABEL, r#for: "pw-new", "New password (min. 10 characters)" }
                input { id: "pw-new", class: INPUT, r#type: "password", autocomplete: "new-password",
                    value: "{new}", oninput: move |e| new.set(e.value()) }
            }
            div { class: "flex flex-col gap-[0.45rem]",
                label { class: LABEL, r#for: "pw-confirm", "Confirm new password" }
                input { id: "pw-confirm", class: INPUT, r#type: "password", autocomplete: "new-password",
                    value: "{confirm}", oninput: move |e| confirm.set(e.value()) }
            }
            div { class: "flex items-center justify-between pt-4 border-t border-[var(--border)]",
                Status { state: state.read().clone() }
                button { class: BTN, r#type: "submit", "Change password" }
            }
        }
    }
}

// ── Users (admin) ─────────────────────────────────────────────────────────────

#[component]
fn UsersSection() -> Element {
    let mut users = use_resource(list_users);
    let mut email = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut admin = use_signal(|| false);
    let mut state = use_signal(|| Option::<Result<String, String>>::None);

    let create = move |evt: Event<FormData>| {
        evt.prevent_default();
        let (e, p, a) = (email.read().clone(), password.read().clone(), *admin.read());
        spawn(async move {
            match create_user(e, p, a).await {
                Ok(u) => {
                    email.set(String::new());
                    password.set(String::new());
                    admin.set(false);
                    state.set(Some(Ok(format!("Created {}", u.email))));
                    users.restart();
                }
                Err(e) => state.set(Some(Err(clean_err(e)))),
            }
        });
    };

    rsx! {
        div { class: CARD,
            h2 { class: H2, "Users" }

            match users.read().as_ref() {
                None => rsx! { span { class: "text-[0.8rem] text-[var(--text-muted)]", "Loading users…" } },
                Some(Err(e)) => rsx! { span { class: "text-[0.8rem] text-[var(--error)]", "{clean_err(e)}" } },
                Some(Ok(list)) => rsx! {
                    div { class: "flex flex-col divide-y divide-[var(--border)]",
                        for u in list.clone() {
                            UserRow { key: "{u.id}", user: u, on_change: move |msg: Result<String, String>| {
                                state.set(Some(msg));
                                users.restart();
                            } }
                        }
                    }
                },
            }

            form { class: "flex flex-col gap-3 pt-4 border-t border-[var(--border)]", onsubmit: create,
                span { class: LABEL, "Add user" }
                input { class: INPUT, r#type: "email", placeholder: "email", autocomplete: "off",
                    value: "{email}", oninput: move |e| email.set(e.value()) }
                input { class: INPUT, r#type: "password", placeholder: "initial password (min. 10)", autocomplete: "new-password",
                    value: "{password}", oninput: move |e| password.set(e.value()) }
                label { class: "flex items-center gap-2 text-[0.8rem] text-[var(--text-muted)]",
                    input { r#type: "checkbox", checked: *admin.read(), onchange: move |e| admin.set(e.checked()) }
                    "Administrator"
                }
                div { class: "flex items-center justify-between",
                    Status { state: state.read().clone() }
                    button { class: BTN, r#type: "submit", "Create user" }
                }
            }
        }
    }
}

#[component]
fn UserRow(user: crate::models::UserSummary, on_change: EventHandler<Result<String, String>>) -> Element {
    let mut new_pw = use_signal(String::new);
    let mut quota = use_signal(|| match user.quota_bytes {
        None => String::new(),
        Some(0) => "unlimited".to_owned(),
        Some(b) => format_bytes(b as u64).replace(' ', ""),
    });
    let id = user.id.clone();
    let used = format_bytes(user.used_bytes.max(0) as u64);
    let role = user.role.as_str();

    let id_del = id.clone();
    let email_del = user.email.clone();
    let id_pw = id.clone();
    let id_q = id.clone();

    rsx! {
        div { class: "flex flex-col gap-2 py-3",
            div { class: "flex items-center justify-between gap-3",
                div { class: "flex flex-col",
                    span { class: "text-[0.85rem] text-[var(--text-bright)]", "{user.email}" }
                    span { class: "text-[0.7rem] text-[var(--text-muted)]", "{role} · using {used}" }
                }
                button { class: BTN_DANGER, r#type: "button",
                    onclick: move |_| {
                        let id = id_del.clone();
                        let email = email_del.clone();
                        spawn(async move {
                            on_change.call(delete_user(id).await.map(|_| format!("Deleted {email}")).map_err(clean_err));
                        });
                    },
                    "Delete"
                }
            }
            div { class: "flex gap-2",
                input { class: INPUT, r#type: "password", placeholder: "new password", autocomplete: "new-password",
                    value: "{new_pw}", oninput: move |e| new_pw.set(e.value()) }
                button { class: BTN, r#type: "button",
                    onclick: move |_| {
                        let id = id_pw.clone();
                        let pw = new_pw.read().clone();
                        spawn(async move {
                            let res = reset_user_password(id, pw).await;
                            if res.is_ok() { new_pw.set(String::new()); }
                            on_change.call(res.map(|_| "Password reset".to_owned()).map_err(clean_err));
                        });
                    },
                    "Reset"
                }
            }
            div { class: "flex gap-2",
                input { class: INPUT, placeholder: "quota (empty = default, e.g. 5GB, unlimited)",
                    value: "{quota}", oninput: move |e| quota.set(e.value()) }
                button { class: BTN, r#type: "button",
                    onclick: move |_| {
                        let id = id_q.clone();
                        let q = quota.read().clone();
                        spawn(async move {
                            on_change.call(set_user_quota(id, q).await.map(|_| "Quota saved".to_owned()).map_err(clean_err));
                        });
                    },
                    "Set quota"
                }
            }
        }
    }
}

// ── Server config (admin) ─────────────────────────────────────────────────────

#[component]
fn ServerConfigSections() -> Element {
    let config_res = use_resource(get_app_config);
    let mut edits: Signal<HashMap<String, String>> = use_signal(HashMap::new);

    use_effect(move || {
        if let Some(Ok(entries)) = config_res.read().as_ref() {
            let mut map = HashMap::new();
            for e in entries {
                map.insert(e.key.clone(), e.value.clone());
            }
            edits.set(map);
        }
    });

    #[allow(unused_mut)]
    let mut save_state: Signal<HashMap<&'static str, Option<Result<(), String>>>> =
        use_signal(HashMap::new);

    rsx! {
        match config_res.read().as_ref() {
            None => rsx! {
                div { class: "flex items-center gap-3 text-[var(--text-muted)] text-[0.8rem]",
                    span { class: "login-spinner" }
                    "Loading configuration…"
                }
            },
            Some(Err(e)) => rsx! {
                div { class: "login-error", span { "Failed to load config: {clean_err(e)}" } }
            },
            Some(Ok(_)) => rsx! {
                for section in SECTIONS {
                    if section.keys.iter().any(|k| edits.read().contains_key(*k)) {
                        if section.editable {
                            EditableSection {
                                title: section.title,
                                section_keys: section.keys,
                                edits,
                                save_state,
                            }
                        } else {
                            ReadonlySection {
                                title: section.title,
                                section_keys: section.keys,
                                edits,
                            }
                        }
                    }
                }
            },
        }
    }
}

// ── Editable section ──────────────────────────────────────────────────────────

#[component]
fn EditableSection(
    title: &'static str,
    section_keys: &'static [&'static str],
    mut edits: Signal<HashMap<String, String>>,
    mut save_state: Signal<HashMap<&'static str, Option<Result<(), String>>>>,
) -> Element {
    let visible_keys: Vec<&'static str> = section_keys
        .iter()
        .copied()
        .filter(|k| edits.read().contains_key(*k))
        .collect();

    let state = save_state.read().get(title).cloned().flatten();
    let keys_for_save = visible_keys.clone();

    let save = move |_| {
        let pairs: Vec<(String, String)> = keys_for_save
            .iter()
            .filter_map(|k| edits.read().get(*k).map(|v| (k.to_string(), v.clone())))
            .collect();

        save_state.write().insert(title, None);

        spawn(async move {
            for (key, value) in pairs {
                if let Err(e) = set_app_config(key, value).await {
                    let raw = e.to_string();
                    let msg = raw.strip_prefix("ServerFnError: ").unwrap_or(&raw).to_owned();
                    save_state.write().insert(title, Some(Err(msg)));
                    return;
                }
            }
            save_state.write().insert(title, Some(Ok(())));
        });
    };

    rsx! {
        div { class: "bg-[var(--surface)] border border-[var(--border)] rounded-lg p-6 flex flex-col gap-5 hover:border-[var(--border-lit)] transition-colors",
            h2 { class: "text-[0.82rem] font-medium tracking-[0.18em] uppercase text-[var(--text-bright)]",
                "{title}"
            }

            div { class: "flex flex-col gap-4",
                for key in &visible_keys {
                    SettingsField { field_key: key, edits, readonly: false }
                }
            }

            QuotaBreakdown { edits }

            div { class: "flex items-center justify-between pt-4 border-t border-[var(--border)]",
                div { class: "text-[0.75rem]",
                    match &state {
                        Some(Ok(())) => rsx! { span { class: "text-[var(--accent)]", "✓ Saved" } },
                        Some(Err(msg)) => rsx! { span { class: "text-[var(--error)]", "{msg}" } },
                        None => rsx! { span {} },
                    }
                }
                button {
                    class: "bg-[var(--accent-dim)] border border-[var(--accent)] text-[var(--accent)] font-medium text-[0.72rem] tracking-[0.15em] uppercase px-4 py-[0.4rem] rounded cursor-pointer hover:bg-[rgba(110,114,251,0.2)] hover:shadow-[0_0_16px_rgba(110,114,251,0.2)] transition-all [[data-theme=light]_&]:hover:bg-[rgba(47,40,148,0.12)]",
                    onclick: save,
                    "Save"
                }
            }
        }
    }
}

// ── Read-only section ─────────────────────────────────────────────────────────

#[component]
fn ReadonlySection(
    title: &'static str,
    section_keys: &'static [&'static str],
    edits: Signal<HashMap<String, String>>,
) -> Element {
    let visible_keys: Vec<&'static str> = section_keys
        .iter()
        .copied()
        .filter(|k| edits.read().contains_key(*k))
        .collect();

    rsx! {
        div { class: "bg-[var(--surface)] border border-[var(--border)] rounded-lg p-6 flex flex-col gap-5 opacity-80",
            // Header
            div { class: "flex items-center gap-2",
                h2 { class: "text-[0.82rem] font-medium tracking-[0.18em] uppercase text-[var(--text-bright)]",
                    "{title}"
                }
                span { class: "text-[0.62rem] tracking-[0.12em] uppercase text-[var(--text-muted)] bg-[var(--surface-2)] border border-[var(--border)] rounded px-[0.4rem] py-[0.12rem]",
                    "read only"
                }
            }

            // Fields (disabled)
            div { class: "flex flex-col gap-4",
                for key in &visible_keys {
                    SettingsField { field_key: key, edits, readonly: true }
                }
            }

            // Informative footer
            div { class: "flex items-start gap-2 pt-4 border-t border-[var(--border)] text-[0.75rem] text-[var(--text-muted)]",
                svg {
                    view_box: "0 0 16 16", fill: "none", stroke: "currentColor",
                    stroke_width: "1.5", style: "width:14px;height:14px;flex-shrink:0;margin-top:1px",
                    circle { cx: "8", cy: "8", r: "7" }
                    path { d: "M8 7v4M8 5.5v.5" }
                }
                span {
                    "To change these values, edit "
                    code { class: "text-[var(--accent)] text-[0.72rem]", "hermes.toml" }
                    " or set the corresponding environment variable, then restart the server."
                }
            }
        }
    }
}

// ── Quota breakdown preview ───────────────────────────────────────────────────

#[component]
fn QuotaBreakdown(edits: Signal<HashMap<String, String>>) -> Element {
    let quota_str = edits.read()
        .get(keys::STORAGE_DEFAULT_QUOTA)
        .cloned()
        .unwrap_or_default();
    let ratio_str = edits.read()
        .get(keys::STORAGE_DEFAULT_LOCAL_RATIO)
        .cloned()
        .unwrap_or_default();

    let ratio = ratio_str.parse::<u8>().unwrap_or(100).clamp(0, 100);
    let quota_bytes = parse_quota_bytes(&quota_str);

    let (local_label, s3_label) = match quota_bytes {
        None => ("unlimited".to_owned(), "unlimited".to_owned()),
        Some(total) => {
            let local = total * ratio as u64 / 100;
            let s3    = total - local;
            (format_bytes(local), format_bytes(s3))
        }
    };

    let local_pct = ratio;
    let s3_pct    = 100u8.saturating_sub(ratio);

    rsx! {
        div { class: "flex flex-col gap-2 bg-[var(--surface-2)] border border-[var(--border)] rounded p-4",
            // Label row
            div { class: "flex justify-between text-[0.68rem] tracking-[0.15em] uppercase text-[var(--text-muted)] mb-1",
                span { "Allocation preview" }
            }

            // Split bar
            div { class: "flex h-[6px] rounded overflow-hidden w-full",
                div {
                    class: "bg-[var(--accent)] transition-all duration-200",
                    style: "width: {local_pct}%",
                }
                div {
                    class: "bg-[var(--info)] transition-all duration-200",
                    style: "width: {s3_pct}%",
                }
            }

            // Legend
            div { class: "flex gap-6 mt-1",
                div { class: "flex flex-col gap-[0.2rem]",
                    div { class: "flex items-center gap-[0.4rem]",
                        span { class: "w-[8px] h-[8px] rounded-sm bg-[var(--accent)] shrink-0" }
                        span { class: "text-[0.7rem] tracking-[0.1em] uppercase text-[var(--text-muted)]", "Local" }
                    }
                    span { class: "text-[0.85rem] font-medium text-[var(--text-bright)]",
                        "{local_label}"
                    }
                    span { class: "text-[0.68rem] text-[var(--text-muted)]", "{local_pct}%" }
                }
                div { class: "w-px bg-[var(--border)] self-stretch" }
                div { class: "flex flex-col gap-[0.2rem]",
                    div { class: "flex items-center gap-[0.4rem]",
                        span { class: "w-[8px] h-[8px] rounded-sm bg-[var(--info)] shrink-0" }
                        span { class: "text-[0.7rem] tracking-[0.1em] uppercase text-[var(--text-muted)]", "S3" }
                    }
                    span { class: "text-[0.85rem] font-medium text-[var(--text-bright)]",
                        "{s3_label}"
                    }
                    span { class: "text-[0.68rem] text-[var(--text-muted)]", "{s3_pct}%" }
                }
            }
        }
    }
}

// ── Field ─────────────────────────────────────────────────────────────────────

#[component]
fn SettingsField(
    field_key: &'static str,
    edits: Signal<HashMap<String, String>>,
    readonly: bool,
) -> Element {
    let meta = field_meta(field_key);
    let value = edits.read().get(field_key).cloned().unwrap_or_default();

    let has_suffix = !meta.suffix.is_empty();

    let input_class = if readonly {
        "w-full bg-[var(--surface-2)] border border-[var(--border)] rounded text-[var(--text-muted)] font-[var(--font)] text-[0.85rem] px-3 py-[0.55rem] outline-none cursor-not-allowed opacity-60"
    } else {
        "w-full bg-[var(--surface-2)] border border-[var(--border)] rounded text-[var(--text)] font-[var(--font)] text-[0.85rem] px-3 py-[0.55rem] outline-none focus:border-[var(--accent)] focus:shadow-[0_0_0_2px_var(--accent-dim)] transition-all"
    };

    let display_value = if has_suffix {
        format!("{value}{}", meta.suffix)
    } else {
        value.clone()
    };

    rsx! {
        div { class: "flex flex-col gap-[0.45rem]",
            label {
                class: "text-[0.7rem] font-medium tracking-[0.18em] uppercase text-[var(--text-muted)]",
                r#for: field_key,
                "{meta.label}"
            }
            input {
                id: field_key,
                class: input_class,
                r#type: if meta.secret { "password" } else { "text" },
                value: "{display_value}",
                readonly,
                spellcheck: false,
                oninput: move |e| {
                    if !readonly {
                        let raw = e.value();
                        let clean = if has_suffix {
                            raw.chars().filter(|c| c.is_ascii_digit()).collect::<String>()
                        } else {
                            raw
                        };
                        edits.write().insert(field_key.to_string(), clean);
                    }
                },
            }
            if !meta.hint.is_empty() {
                span { class: "text-[0.7rem] text-[var(--text-muted)] opacity-55",
                    "{meta.hint}"
                }
            }
        }
    }
}
