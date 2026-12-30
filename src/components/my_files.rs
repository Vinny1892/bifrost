//! "My files": the signed-in user's own stored files. Whatever they upload on
//! one device (the phone, the iPhone Shortcut, another computer) shows up
//! here on the others, so no link has to be passed around.

use dioxus::prelude::*;

use crate::{api::list_my_files, app::Route, models::MyFile};

/// How often the list refreshes itself while the page is open.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
const REFRESH_MS: u32 = 20_000;

fn human_size(b: i64) -> String {
    let b = b.max(0) as f64;
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if b < 1024.0 {
        return format!("{b} B");
    }
    let mut v = b / 1024.0;
    let mut unit = UNITS[0];
    for u in &UNITS[1..] {
        if v < 1024.0 {
            break;
        }
        v /= 1024.0;
        unit = u;
    }
    format!("{v:.1} {unit}")
}

/// "expires in 6d" / "expires in 5h" / "expires soon".
fn expires_in(expires_at: &str) -> String {
    let Ok(at) = chrono::DateTime::parse_from_rfc3339(expires_at) else {
        return String::new();
    };
    let left = at.with_timezone(&chrono::Utc) - chrono::Utc::now();
    if left.num_days() >= 1 {
        format!("expires in {}d", left.num_days())
    } else if left.num_hours() >= 1 {
        format!("expires in {}h", left.num_hours())
    } else {
        "expires soon".to_owned()
    }
}

/// The list. Bump `refresh` to reload it now (e.g. after an upload).
#[component]
pub fn MyFiles(refresh: u32) -> Element {
    #[allow(unused_mut)]
    let mut tick = use_signal(|| 0u32);

    // Periodic refresh, so a file sent from the phone appears on its own.
    use_future(move || async move {
        #[cfg(target_arch = "wasm32")]
        loop {
            let mut ev = dioxus::document::eval(&format!(
                "await new Promise(r => setTimeout(r, {REFRESH_MS})); dioxus.send(true);"
            ));
            let _ = ev.recv::<bool>().await;
            tick += 1;
        }
    });

    let files = use_resource(move || async move {
        let _ = (refresh, tick());
        list_my_files().await
    });

    let body = match &*files.read() {
        None => rsx! { p { class: "py-3 text-[0.85rem] text-[var(--text-muted)]", "loading…" } },
        Some(Err(_)) => rsx! { p { class: "py-3 text-[0.85rem] text-[var(--text-muted)]", "could not load your files" } },
        Some(Ok(list)) if list.is_empty() => rsx! {
            p { class: "py-3 text-[0.85rem] text-[var(--text-muted)]", "nothing yet — what you send from any device shows up here" }
        },
        Some(Ok(list)) => rsx! {
            ul { class: "flex flex-col",
                for f in list.iter().cloned() {
                    MyFileRow { key: "{f.id}", file: f }
                }
            }
        },
    };

    rsx! {
        section { class: "mt-8 bg-[var(--surface)] border border-[var(--border)] rounded-[var(--radius-lg)] overflow-hidden",
            div { class: "px-5 py-3 border-b border-[var(--border)] flex items-center justify-between text-[0.8rem] uppercase tracking-[0.12em] text-[var(--text-muted)]",
                span { "my files" }
                button {
                    class: "text-[var(--accent)] uppercase tracking-[0.12em] text-[0.75rem] bg-transparent border-none cursor-pointer",
                    title: "Refresh",
                    onclick: move |_| tick += 1,
                    "refresh"
                }
            }
            div { class: "px-5 py-2", {body} }
        }
    }
}

#[component]
fn MyFileRow(file: MyFile) -> Element {
    let size = human_size(file.size);
    let expires = expires_in(&file.expires_at);
    let href = format!("/f/{}", file.id);
    rsx! {
        li { class: "flex items-center gap-3 py-3 border-b border-[var(--border)] last:border-b-0",
            div { class: "flex-1 min-w-0",
                Link {
                    to: Route::Download { file_id: file.id.clone() },
                    class: "block truncate text-[var(--text)] no-underline hover:text-[var(--accent)]",
                    "{file.filename}"
                }
                span { class: "text-[0.75rem] text-[var(--text-muted)]", "{size} · {expires}" }
            }
            a {
                class: "btn btn-ghost shrink-0",
                href: "{href}",
                download: "{file.filename}",
                "download"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::human_size;

    #[test]
    fn sizes_read_naturally() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(5 * 1024 * 1024), "5.0 MB");
    }
}
