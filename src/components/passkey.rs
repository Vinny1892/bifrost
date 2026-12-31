//! Rust side of `assets/passkey.js`: every call goes through `eval`, so it only
//! does something in the browser.

#[cfg(target_arch = "wasm32")]
use dioxus::document::eval;

/// Why a browser call failed.
#[derive(Debug, Clone, Copy, PartialEq)]
// Only the browser build makes the specific variants.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub enum JsError {
    /// The user closed the prompt, or another request replaced this one.
    Cancelled,
    /// The autofill request got too old: start a new ceremony.
    Rearm,
    /// This authenticator already holds a passkey for the account.
    AlreadyRegistered,
    Failed,
}

/// Awaits the JavaScript expression `body`, which reads `arg`, once
/// `passkey.js` has loaded.
#[cfg_attr(not(target_arch = "wasm32"), allow(unused_variables))]
async fn call(body: &str, arg: serde_json::Value) -> Result<String, JsError> {
    #[cfg(target_arch = "wasm32")]
    {
        let mut ev = eval(&format!(
            "const arg = await dioxus.recv();\
             for (let i = 0; i < 100 && !window.bifrostGet; i++) await new Promise(r => setTimeout(r, 50));\
             try {{ dioxus.send([true, String(await ({body}))]); }}\
             catch (e) {{ dioxus.send([false, String(e && e.name)]); }}"
        ));
        ev.send(arg).map_err(|_| JsError::Failed)?;
        match ev.recv::<(bool, String)>().await {
            Ok((true, value)) => Ok(value),
            Ok((false, name)) => Err(match name.as_str() {
                "AbortError" | "NotAllowedError" => JsError::Cancelled,
                "RearmError" => JsError::Rearm,
                "InvalidStateError" => JsError::AlreadyRegistered,
                _ => JsError::Failed,
            }),
            Err(_) => Err(JsError::Failed),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    Err(JsError::Failed)
}

/// Whether passkeys work on this page: the browser has WebAuthn and the page is
/// on the server's `base_url`.
pub async fn supported() -> bool {
    let Ok(origin) = crate::api::passkey_origin().await else {
        return false;
    };
    let body = "(document.documentElement.setAttribute('data-base-url', arg), window.bifrostPasskeySupported())";
    call(body, origin.into()).await.is_ok_and(|v| v == "true")
}

/// Whether the browser can offer passkeys through autofill.
pub async fn conditional_available() -> bool {
    call("window.bifrostConditionalAvailable()", serde_json::Value::Null)
        .await
        .is_ok_and(|v| v == "true")
}

/// `navigator.credentials.create`; returns the credential JSON.
pub async fn create(options: &str) -> Result<String, JsError> {
    call("window.bifrostCreate(arg)", options.into()).await
}

/// `navigator.credentials.get`; returns the assertion JSON.
pub async fn get(options: &str, conditional: bool) -> Result<String, JsError> {
    call(
        "window.bifrostGet(arg[0], arg[1])",
        serde_json::json!([options, conditional]),
    )
    .await
}

/// Cancels a pending autofill request.
pub fn abort_conditional() {
    #[cfg(target_arch = "wasm32")]
    let _ = eval("window.bifrostAbortConditional?.()");
}

/// Copies `text` to the clipboard (needs HTTPS or localhost).
pub async fn copy(text: String) -> bool {
    call("navigator.clipboard.writeText(arg)", text.into()).await.is_ok()
}
