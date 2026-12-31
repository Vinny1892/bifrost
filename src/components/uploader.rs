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
/// `{auth: true}` (session gone) and finally `"done"`.
///
/// Files up to 32 MiB go in one `POST /api/upload`. Bigger ones go in chunks
/// (`/api/upload/chunked`, see `server::chunked`), because Cloudflare refuses
/// any request over 100 MB: chunks are sent in order, each retried with a
/// growing wait (3 times on network errors and 502/503/504, for up to a minute
/// on 408/429), and on failure the upload is aborted.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
const UPLOAD_JS: &str = r#"
window.bifrostUpload = window.bifrostUpload || function (files, send) {
  const SINGLE_MAX = 32 * 1024 * 1024;
  const RETRIES = 3;
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  // One XHR; resolves {status, text} (status 0 = network error).
  const request = (method, url, body, type, onprogress) => new Promise((resolve) => {
    const xhr = new XMLHttpRequest();
    xhr.open(method, url);
    if (type) xhr.setRequestHeader("Content-Type", type);
    if (onprogress) xhr.upload.onprogress = (e) => { if (e.lengthComputable) onprogress(e.loaded); };
    xhr.onload = () => resolve({ status: xhr.status, text: xhr.responseText });
    xhr.onerror = () => resolve({ status: 0, text: "" });
    xhr.send(body);
  });
  const fail = (file, r) => {
    if (r.status === 401) send({ auth: true });
    else send({ error: `${file.name}: ${r.status === 0 ? "network error" : (r.text || ("upload failed (" + r.status + ")"))}` });
  };
  const finish = (file, r) => {
    if (r.status !== 200) return fail(file, r);
    try { send({ ok: JSON.parse(r.text) }); } catch { send({ error: "Invalid server response" }); }
  };
  const percent = (done, total) => send({ progress: total ? Math.round((done / total) * 100) : 100 });

  const single = async (file) => {
    const fd = new FormData();
    fd.append("file", file);
    finish(file, await request("POST", "/api/upload", fd, null, (n) => percent(n, file.size)));
  };

  const chunked = async (file) => {
    const start = await request("POST", "/api/upload/chunked",
      JSON.stringify({ filename: file.name, size: file.size, content_type: file.type || null }),
      "application/json");
    if (start.status !== 200) return fail(file, start);
    let init;
    try { init = JSON.parse(start.text); } catch { return send({ error: "Invalid server response" }); }
    const base = `/api/upload/chunked/${init.upload_id}`;
    const count = Math.ceil(file.size / init.chunk_size);
    for (let i = 0; i < count; i++) {
      const offset = i * init.chunk_size;
      const blob = file.slice(offset, Math.min(offset + init.chunk_size, file.size));
      let r;
      const started = Date.now();
      for (let tries = 1; ; tries++) {
        r = await request("PUT", `${base}/${i}`, blob, "application/octet-stream",
          (n) => percent(offset + n, file.size));
        // Only a broken connection, a stalled chunk (408), a rate limit or
        // "previous chunk still in flight" (429) or a proxy/gateway hiccup is
        // retried. Other answers (400/413/500…) are final: on a 500 Bifrost
        // has already dropped the upload.
        if (![0, 408, 429, 502, 503, 504].includes(r.status)) break;
        // 408/429 can last until an old request times out on the server
        // (up to 30 s): keep trying for a minute, waits capped at 5 s.
        // Other errors get RETRIES more tries.
        const patient = r.status === 408 || r.status === 429;
        if (patient ? Date.now() - started >= 60000 : tries > RETRIES) break;
        await sleep(Math.min(1000 * 2 ** (tries - 1), 5000));
      }
      if (r.status !== 200) {
        request("DELETE", base);
        return fail(file, r);
      }
    }
    const done = await request("POST", `${base}/complete`);
    if (done.status !== 200) request("DELETE", base);
    finish(file, done);
  };

  const one = (file) => (file.size > SINGLE_MAX ? chunked(file) : single(file));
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
                    span { class: "drop-zone-hint", "drop files here or click to browse" }
                    span { class: "drop-zone-hint-sub", "stored 7 days · only signed-in users can download" }
                }
            }
        }
    }
}
