//! File uploader component.
//!
//! Renders a drag-and-drop / click-to-browse file input. When the user selects
//! files, they are sent with `XMLHttpRequest` (for progress): one
//! `POST /api/upload` up to 32 MiB, in chunks through `/api/upload/chunked`
//! above that. The session cookie goes along automatically.

use dioxus::prelude::*;
#[cfg(target_arch = "wasm32")]
use dioxus::document::eval;

use crate::models::UploadResponse;

/// Props for [`FileUploader`].
#[derive(Props, Clone, PartialEq)]
pub struct FileUploaderProps {
    /// Called once per successfully uploaded file.
    pub on_uploaded: EventHandler<UploadResponse>,
}

/// Uploads every file in `files` (a `FileList` or array) with XHR (for
/// progress) and reports back through `dioxus.send`:
/// `{progress: 0..100}`, `{ok: UploadResponse}`, `{error: "..."}`,
/// `{auth: true}` (session gone) and finally `"done"`. A chunked upload too
/// slow for the chunk deadline also sends `{slow: {id, text}}` (repeatedly,
/// refined) and `{slow_end: id}`; `window.bifrostCancelUpload(id)` stops it,
/// answered with `{cancelled: filename}`.
///
/// Files up to 32 MiB go in one `POST /api/upload`. Bigger ones go in chunks
/// (`/api/upload/chunked`, see `server::chunked`), because Cloudflare refuses
/// any request over 100 MB: chunks are sent in order, each retried with a
/// growing wait (3 times on network errors and 502/503/504, for up to a minute
/// on 408/429), and on failure the upload is aborted.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
const UPLOAD_JS: &str = include_str!("upload.js");

/// Aborts the chunked upload `id` (see `upload.js`).
fn cancel_upload(id: u32) {
    #[cfg(target_arch = "wasm32")]
    eval(&format!("window.bifrostCancelUpload && window.bifrostCancelUpload({id});"));
    #[cfg(not(target_arch = "wasm32"))]
    let _ = id;
}

/// Interactive file upload widget.
#[component]
pub fn FileUploader(props: FileUploaderProps) -> Element {
    #[allow(unused_mut)]
    let mut uploading = use_signal(|| false);
    #[allow(unused_mut)]
    let mut progress = use_signal(|| 0u32);
    #[allow(unused_mut)]
    let mut error_msg = use_signal(|| Option::<String>::None);
    // Slow-connection warning of a chunked upload: (upload id, text).
    #[allow(unused_mut)]
    let mut slow = use_signal(|| Option::<(u32, String)>::None);
    #[allow(unused_mut)]
    let mut cancelled_msg = use_signal(|| Option::<String>::None);
    #[allow(unused_mut)]
    let mut is_dragging = use_signal(|| false);

    // One listener for both drag-and-drop and the file input; every upload
    // goes through `window.bifrostUpload`.
    use_effect(move || {
        let _on_uploaded = props.on_uploaded;
        spawn(async move {
            #[cfg(target_arch = "wasm32")]
            {
                let mut ev = eval(&format!(r#"
                    {UPLOAD_JS}
                    const el = document.getElementById("drop-zone-server");
                    if (!el) return;
                    const input = el.querySelector('input[type="file"]');
                    const send = (m) => dioxus.send(m);
                    const start = (files) => {{
                        if (!files || files.length === 0) return;
                        send("started");
                        window.bifrostUpload(Array.from(files), send).then(() => {{ if (input) input.value = ""; }});
                    }};
                    el.addEventListener("dragover", e => {{ e.preventDefault(); e.stopPropagation(); send("dragging"); }});
                    el.addEventListener("dragleave", e => {{ e.preventDefault(); e.stopPropagation(); send("left"); }});
                    el.addEventListener("drop", e => {{
                        e.preventDefault(); e.stopPropagation(); send("left");
                        start(e.dataTransfer.files);
                    }});
                    if (input) input.addEventListener("change", () => start(input.files));
                "#));

                while let Ok(msg) = ev.recv::<serde_json::Value>().await {
                    match msg {
                        serde_json::Value::String(s) => match s.as_str() {
                            "dragging" => is_dragging.set(true),
                            "left" => is_dragging.set(false),
                            "started" => {
                                uploading.set(true);
                                progress.set(0);
                                error_msg.set(None);
                                cancelled_msg.set(None);
                            }
                            "done" => uploading.set(false),
                            _ => {}
                        },
                        serde_json::Value::Object(map) => {
                            if let Some(p) = map.get("progress").and_then(|v| v.as_u64()) {
                                progress.set(p.min(100) as u32);
                            } else if let Some(ok) = map.get("ok") {
                                if let Ok(resp) = serde_json::from_value::<UploadResponse>(ok.clone()) {
                                    _on_uploaded.call(resp);
                                }
                            } else if let Some(w) = map.get("slow") {
                                let id = w.get("id").and_then(|v| v.as_u64());
                                let text = w.get("text").and_then(|v| v.as_str());
                                if let (Some(id), Some(text)) = (id, text) {
                                    slow.set(Some((id as u32, text.to_string())));
                                }
                            } else if let Some(id) = map.get("slow_end").and_then(|v| v.as_u64()) {
                                let shown = slow.peek().as_ref().map(|(shown, _)| u64::from(*shown));
                                if shown == Some(id) {
                                    slow.set(None);
                                }
                            } else if let Some(name) = map.get("cancelled").and_then(|v| v.as_str()) {
                                cancelled_msg.set(Some(format!("Envio de {name} cancelado.")));
                            } else if map.contains_key("auth") {
                                crate::app::redirect_to_login();
                            } else if let Some(err) = map.get("error").and_then(|v| v.as_str()) {
                                error_msg.set(Some(err.to_string()));
                            }
                        }
                        _ => {}
                    }
                }
            }
        });
    });

    rsx! {
        div { class: "w-full",
            if let Some(ref err) = *error_msg.read() {
                div { class: "uploader-error", role: "alert", "{err}" }
            }

            if let Some(ref msg) = *cancelled_msg.read() {
                div { class: "mb-3 text-sm text-slate-400", role: "status", "{msg}" }
            }

            // Outside the label: a click inside it would open the file dialog.
            if let Some((id, text)) = slow() {
                div {
                    class: "mb-3 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-sm text-amber-300 [[data-theme=light]_&]:text-amber-800",
                    role: "alert",
                    span { class: "flex-1", "{text}" }
                    button {
                        r#type: "button",
                        class: "cursor-pointer rounded-md border border-amber-500/60 px-3 py-1 font-medium hover:bg-amber-500/20",
                        onclick: move |_| cancel_upload(id),
                        "Cancelar"
                    }
                }
            }

            label {
                id: "drop-zone-server",
                class: if *is_dragging.read() { "drop-zone dragging" } else { "drop-zone" },

                input {
                    r#type: "file",
                    multiple: true,
                    style: "display:none",
                }

                // Upload icon
                svg {
                    class: "drop-zone-icon",
                    fill: "none",
                    stroke: "currentColor",
                    view_box: "0 0 24 24",
                    stroke_width: "1.5",
                    stroke_linecap: "round",
                    stroke_linejoin: "round",
                    path { d: "M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" }
                    path { d: "M17 8l-5-5-5 5" }
                    path { d: "M12 3v12" }
                }

                if *uploading.read() {
                    span { class: "drop-zone-hint drop-zone-uploading", "uploading {progress}%" }
                    span { class: "drop-zone-hint-sub", "please wait" }
                } else {
                    span { class: "drop-zone-hint", "drop files here or click to browse" }
                    span { class: "drop-zone-hint-sub", "stored 7 days · only signed-in users can download" }
                }
            }
        }
    }
}
