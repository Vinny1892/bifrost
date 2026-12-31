//! The step-up dialog: a fresh second factor before a sensitive action.

use std::fmt::Display;
use std::future::Future;

use dioxus::prelude::*;
use futures_channel::oneshot;

use crate::api::{get_security_status, step_up_passkey_finish, step_up_passkey_start, step_up_totp};
use crate::components::passkey;
use crate::components::two_factor::{
    js_error, retry_after_step_up, security_error, CodeForm, ALT_BUTTON, LINK, TEXT,
};

pub const OVERLAY: &str = "fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/60";
pub const DIALOG: &str = "w-full max-w-sm max-h-full overflow-y-auto bg-[var(--surface)] border border-[var(--border-lit)] rounded-lg p-6 flex flex-col gap-5";

/// Handle to the page's [`StepUpDialog`].
#[derive(Clone, Copy)]
pub struct StepUp {
    /// The action waiting for the dialog's answer.
    waiting: Signal<Option<oneshot::Sender<bool>>>,
}

/// Makes the [`StepUp`] of the page and its children.
pub fn use_step_up_provider() {
    let waiting = use_signal(|| None);
    use_context_provider(|| StepUp { waiting });
}

impl StepUp {
    /// Runs a sensitive server function, opening the dialog if the server asks
    /// for a step-up. `None` when the user cancels.
    pub async fn run<T, E: Display, Fut>(self, call: impl FnMut() -> Fut) -> Option<Result<T, String>>
    where
        Fut: Future<Output = Result<T, E>>,
    {
        retry_after_step_up(call, || async move {
            let (answer, asked) = oneshot::channel();
            let mut waiting = self.waiting;
            // A dialog already open is dropped, which cancels its action.
            waiting.set(Some(answer));
            asked.await.unwrap_or(false)
        })
        .await
    }

    fn answer(mut self, confirmed: bool) {
        let waiting = self.waiting.write().take();
        if let Some(waiting) = waiting {
            let _ = waiting.send(confirmed);
        }
    }
}

/// Renders the dialog while an action waits for a step-up.
#[component]
pub fn StepUpDialog(email: String) -> Element {
    let step_up = use_context::<StepUp>();
    if step_up.waiting.read().is_none() {
        return rsx! {};
    }
    rsx! { StepUpForm { email } }
}

#[component]
fn StepUpForm(email: String) -> Element {
    let step_up = use_context::<StepUp>();
    let status = use_resource(get_security_status);
    // Only rendered after a click, so never during server rendering.
    let passkeys_here = use_resource(passkey::supported);
    let mut code = use_signal(String::new);
    let mut busy = use_signal(|| false);
    let mut error = use_signal(|| Option::<String>::None);

    let submit = move |value: String| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error.set(None);
        spawn(async move {
            match step_up_totp(value).await {
                Ok(()) => step_up.answer(true),
                Err(e) => {
                    code.set(String::new());
                    error.set(Some(security_error(&e.to_string())));
                    busy.set(false);
                }
            }
        });
    };

    let with_passkey = move |_| {
        if *busy.peek() {
            return;
        }
        busy.set(true);
        error.set(None);
        spawn(async move {
            let failed = 'ceremony: {
                let options = match step_up_passkey_start().await {
                    Ok(options) => options,
                    Err(e) => break 'ceremony security_error(&e.to_string()),
                };
                let credential = match passkey::get(&options, false).await {
                    Ok(credential) => credential,
                    Err(e) => break 'ceremony js_error(e).to_owned(),
                };
                match step_up_passkey_finish(credential).await {
                    Ok(()) => return step_up.answer(true),
                    Err(e) => security_error(&e.to_string()),
                }
            };
            error.set(Some(failed));
            busy.set(false);
        });
    };

    rsx! {
        div { class: OVERLAY,
            div { class: DIALOG, role: "dialog", aria_modal: "true", aria_label: "Confirme que é você",
                p { class: TEXT, "Confirme que é você para continuar." }
                match status.read().as_ref() {
                    None => rsx! { p { class: TEXT, "Carregando…" } },
                    Some(Err(e)) => rsx! { p { class: "text-[0.8rem] text-[var(--error)]", {security_error(&e.to_string())} } },
                    Some(Ok(st)) => {
                        let has_passkey = !st.passkeys.is_empty();
                        let here = passkeys_here() == Some(true);
                        rsx! {
                            if has_passkey && here {
                                button { class: ALT_BUTTON, r#type: "button", disabled: busy(), onclick: with_passkey, "Confirmar com passkey" }
                            }
                            if st.totp {
                                CodeForm { id: "step-up-code", email: email.clone(), code, recovery: false, busy, onsubmit: submit }
                            } else if passkeys_here() == Some(false) {
                                p { class: TEXT, "Passkeys não funcionam neste endereço ou navegador." }
                            }
                        }
                    }
                }
                if let Some(message) = error() {
                    p { class: "text-[0.8rem] text-[var(--error)]", role: "alert", "{message}" }
                }
                // Not while a request runs: the server could still accept it.
                button { class: LINK, r#type: "button", disabled: busy(), onclick: move |_| step_up.answer(false), "Cancelar" }
            }
        }
    }
}
