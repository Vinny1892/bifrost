//! File uploader component.
//!
//! Renders a drag-and-drop / click-to-browse file input. When the user selects
//! files (or pastes them with Ctrl+V), they are streamed to `POST /api/upload` with `XMLHttpRequest` (for
//! progress). The session cookie goes along automatically.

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

/// Uploads every file in `files` (a `FileList` or array) to `/api/upload`
/// with XHR (for progress) and reports back through `dioxus.send`:
/// `{progress: 0..100}`, `{ok: UploadResponse}`, `{error: "..."}`,
/// `{auth: true}` (session gone) and finally `"done"`.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
const UPLOAD_JS: &str = r#"
window.bifrostUpload = window.bifrostUpload || function (files, send) {
  const one = (file) => new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    const fd = new FormData();
    fd.append("file", file);
    xhr.open("POST", "/api/upload");
    xhr.upload.onprogress = (e) => {
      if (e.lengthComputable) send({ progress: Math.round((e.loaded / e.total) * 100) });
    };
    xhr.onload = () => {
      if (xhr.status === 200) {
        try { send({ ok: JSON.parse(xhr.responseText) }); } catch { send({ error: "Invalid server response" }); }
      } else if (xhr.status === 401) {
        send({ auth: true });
      } else {
        send({ error: `${file.name}: ${xhr.responseText || ("upload failed (" + xhr.status + ")")}` });
      }
      resolve();
    };
    xhr.onerror = () => { send({ error: `${file.name}: network error` }); resolve(); };
    xhr.send(fd);
  });
  return (async () => { for (const f of files) await one(f); send("done"); })();
};
"#;

/// Interactive file upload widget.
#[component]
pub fn FileUploader(props: FileUploaderProps) -> Element {
    #[allow(unused_mut)]
    let mut uploading = use_signal(|| false);
    #[allow(unused_mut)]
    let mut progress = use_signal(|| 0u32);
    #[allow(unused_mut)]
    let mut error_msg = use_signal(|| Option::<String>::None);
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
                    // Ctrl+V / Cmd+V with a file or screenshot uploads it. One
                    // document listener; it calls whichever uploader is mounted.
                    window.__bifrostPaste = (files) => {{ if (document.body.contains(el)) start(files); }};
                    if (!window.__bifrostPasteBound) {{
                        window.__bifrostPasteBound = true;
                        document.addEventListener("paste", e => {{
                            const t = e.target;
                            if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.isContentEditable)) return;
                            const files = e.clipboardData && e.clipboardData.files;
                            if (!files || files.length === 0 || !window.__bifrostPaste) return;
                            e.preventDefault();
                            window.__bifrostPaste(files);
                        }});
                    }}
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
                    span { class: "drop-zone-hint", "drop, paste or click to browse" }
                    span { class: "drop-zone-hint-sub", "stored 7 days · only signed-in users can download" }
                }
            }
        }
    }
}
