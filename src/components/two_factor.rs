//! Second-factor pieces shared by the login page, Settings and the step-up
//! dialog.

use std::fmt::Display;
use std::future::Future;

use dioxus::prelude::*;

use crate::components::passkey::{self, JsError};
use crate::models::TotpEnrollmentView;

pub const LABEL: &str = "text-[0.75rem] font-medium tracking-[0.2em] uppercase text-[var(--text-muted)]";
pub const LINK: &str = "bg-transparent border-0 p-0 cursor-pointer text-left text-[0.75rem] tracking-[0.12em] uppercase text-[var(--text-muted)] hover:text-[var(--accent)] underline";
pub const ALT_BUTTON: &str = "w-full py-4 px-6 bg-transparent border border-[var(--border)] rounded-[var(--radius)] cursor-pointer text-[0.8rem] tracking-[0.2em] uppercase text-[var(--text)] hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:opacity-60 disabled:cursor-not-allowed";
pub const TEXT: &str = "text-[0.85rem] text-[var(--text-muted)] leading-relaxed";

/// A server error without the wrapper Dioxus puts around it.
pub fn clean_error(raw: &str) -> String {
    raw.strip_prefix("error running server function: ")
        .or_else(|| raw.strip_prefix("ServerFnError: "))
        .unwrap_or(raw)
        .trim_end_matches(" (details: None)")
        .to_string()
}

/// A server error as the user should read it.
pub fn security_error(raw: &str) -> String {
    let message = clean_error(raw);
    let copy = match message.as_str() {
        crate::api::INVALID_CODE => "Código inválido",
        crate::api::CODE_ALREADY_USED => "Código já usado, espere o próximo",
        crate::api::STEP_UP_REQUIRED => "Confirme de novo para continuar",
        crate::api::TOTP_ALREADY_ENABLED => "O app autenticador já está ativo",
        "enable 2FA on your own account first" => "Ative o 2FA na sua conta primeiro",
        "2FA is required; add another method first" => "O 2FA é obrigatório: adicione outro método antes",
        "no totp enrollment pending" => "Cadastro do app expirou, comece de novo",
        "passkey verification failed" => "Não foi possível confirmar a passkey",
        "passkeys unavailable on this host" => "Passkeys não funcionam neste endereço",
        m if m.starts_with("too many") => "Muitas tentativas, aguarde",
        _ => return message,
    };
    copy.to_owned()
}

/// What to tell the user when the browser refused a passkey call.
pub fn js_error(e: JsError) -> &'static str {
    match e {
        JsError::Cancelled | JsError::Rearm => "Pedido de passkey cancelado",
        JsError::AlreadyRegistered => "Este autenticador já tem uma passkey desta conta",
        JsError::Failed => "Não foi possível usar a passkey",
    }
}

/// `2026-12-30T…` → `30/12/2026`; anything else unchanged.
pub fn format_date(raw: &str) -> String {
    match raw.get(..10).map(|d| d.split('-').collect::<Vec<_>>()).as_deref() {
        Some([year, month, day]) => format!("{day}/{month}/{year}"),
        _ => raw.to_owned(),
    }
}

/// Runs `call`; if it asks for a step-up, asks `confirm` and runs it once
/// more. `None` when the user gives up. Errors come ready to show.
pub async fn retry_after_step_up<T, E, F, Fut, C, Confirm>(
    mut call: F,
    confirm: C,
) -> Option<Result<T, String>>
where
    E: Display,
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T, E>>,
    C: FnOnce() -> Confirm,
    Confirm: Future<Output = bool>,
{
    let mut result = call().await;
    if matches!(&result, Err(e) if clean_error(&e.to_string()) == crate::api::STEP_UP_REQUIRED) {
        if !confirm().await {
            return None;
        }
        result = call().await;
    }
    Some(result.map_err(|e| security_error(&e.to_string())))
}

/// The code input, with the e-mail beside it so password managers know which
/// account's code to fill.
#[component]
pub fn CodeForm(
    /// Id of the code input, unique on the page.
    id: &'static str,
    email: String,
    code: Signal<String>,
    /// A recovery code instead of the authenticator's.
    recovery: bool,
    busy: Signal<bool>,
    onsubmit: EventHandler<String>,
) -> Element {
    rsx! {
        form {
            class: "flex flex-col gap-6",
            onsubmit: move |evt: Event<FormData>| {
                evt.prevent_default();
                let value = code.peek().trim().to_owned();
                if !value.is_empty() {
                    onsubmit.call(value);
                }
            },
            input {
                class: "sr-only",
                r#type: "text",
                name: "username",
                autocomplete: "username",
                tabindex: "-1",
                readonly: true,
                value: "{email}",
            }
            div { class: "flex flex-col gap-[0.65rem]",
                label { class: LABEL, r#for: id,
                    if recovery { "Código de recuperação" } else { "Código de 6 dígitos" }
                }
                // Two elements, so no attribute of one survives on the other.
                if recovery {
                    input {
                        id: id,
                        class: "login-input",
                        r#type: "text",
                        autocomplete: "off",
                        spellcheck: false,
                        maxlength: "11",
                        placeholder: "xxxxx-xxxxx",
                        value: "{code}",
                        oninput: move |e| code.set(e.value()),
                        disabled: busy(),
                    }
                } else {
                    input {
                        id: id,
                        class: "login-input",
                        r#type: "text",
                        name: "totp",
                        autocomplete: "one-time-code",
                        inputmode: "numeric",
                        pattern: "[0-9]*",
                        maxlength: "6",
                        placeholder: "000000",
                        value: "{code}",
                        oninput: move |e| code.set(e.value()),
                        disabled: busy(),
                    }
                }
            }
            button {
                class: if busy() { "login-btn login-btn--busy" } else { "login-btn" },
                r#type: "submit",
                disabled: busy(),
                span { class: "login-btn-content", "Confirmar" }
            }
        }
    }
}

/// A TOTP secret to add to an authenticator: QR code, link and the key.
#[component]
pub fn TotpSecret(view: TotpEnrollmentView) -> Element {
    let mut copied = use_signal(|| Option::<bool>::None);
    let secret = view.secret.clone();

    rsx! {
        p { class: TEXT, "Leia o QR code no app autenticador (ou no 1Password) e digite o código gerado." }
        img {
            class: "w-48 h-48 self-center rounded-md bg-white p-2 [image-rendering:pixelated]",
            src: "data:image/png;base64,{view.qr_png_base64}",
            alt: "QR code do TOTP",
        }
        a { class: "text-[0.8rem] text-center text-[var(--accent)] underline", href: "{view.otpauth_url}", "Abrir no app autenticador" }
        div { class: "flex flex-col gap-2",
            span { class: LABEL, "Ou digite a chave" }
            code { class: "font-mono text-[0.85rem] text-[var(--text)] break-all select-all", "{view.secret}" }
            button {
                class: LINK,
                r#type: "button",
                onclick: move |_| {
                    let secret = secret.clone();
                    spawn(async move { copied.set(Some(passkey::copy(secret).await)) });
                },
                match copied() {
                    Some(true) => "Copiado",
                    Some(false) => "Não foi possível copiar",
                    None => "Copiar",
                }
            }
        }
    }
}

/// Label of the copy button, given the last list copied and whether it worked.
/// A newer list than that one has not been copied.
fn copy_label(copied: Option<&(String, bool)>, codes: &str) -> &'static str {
    match copied {
        Some((last, true)) if last == codes => "Copiados",
        Some((last, false)) if last == codes => "Não foi possível copiar",
        _ => "Copiar todos",
    }
}

/// Recovery codes, which the server shows only once, and a button to copy them.
#[component]
pub fn RecoveryCodes(codes: Vec<String>) -> Element {
    let mut copied = use_signal(|| Option::<(String, bool)>::None);
    let all = codes.join("\n");
    let label = copy_label(copied.read().as_ref(), &all);

    rsx! {
        p { class: TEXT, "Guarde os códigos de recuperação: cada um vale uma vez e eles não serão mostrados de novo." }
        ul { class: "grid grid-cols-2 gap-2 list-none p-0 m-0 font-mono text-[0.9rem] text-[var(--text)]",
            for code in codes.iter() {
                li { key: "{code}", "{code}" }
            }
        }
        button {
            class: ALT_BUTTON,
            r#type: "button",
            onclick: move |_| {
                let all = all.clone();
                spawn(async move {
                    let worked = passkey::copy(all.clone()).await;
                    copied.set(Some((all, worked)));
                });
            },
            "{label}"
        }
    }
}

#[cfg(all(test, feature = "server"))]
mod tests {
    use std::cell::Cell;

    use super::*;

    fn wrapped(message: &str) -> String {
        format!("error running server function: {message} (details: None)")
    }

    #[test]
    fn server_errors_become_portuguese_copy() {
        for (raw, copy) in [
            ("code already used, wait for the next one", "Código já usado, espere o próximo"),
            ("enable 2FA on your own account first", "Ative o 2FA na sua conta primeiro"),
            ("2FA is required; add another method first", "O 2FA é obrigatório: adicione outro método antes"),
            ("invalid code", "Código inválido"),
            ("passkey verification failed", "Não foi possível confirmar a passkey"),
            ("too many failed attempts, try again in 15 minutes", "Muitas tentativas, aguarde"),
            ("user not found", "user not found"),
        ] {
            assert_eq!(security_error(&wrapped(raw)), copy);
        }
    }

    #[test]
    fn a_dropped_enrolment_says_to_start_over() {
        assert_eq!(
            security_error(&wrapped("no totp enrollment pending")),
            "Cadastro do app expirou, comece de novo"
        );
    }

    #[test]
    fn new_codes_are_not_shown_as_copied() {
        let done = ("a\nb".to_owned(), true);
        assert_eq!(copy_label(None, "a\nb"), "Copiar todos");
        assert_eq!(copy_label(Some(&done), "a\nb"), "Copiados");
        assert_eq!(copy_label(Some(&done), "c\nd"), "Copiar todos");
        assert_eq!(copy_label(Some(&("a\nb".to_owned(), false)), "a\nb"), "Não foi possível copiar");
    }

    #[test]
    fn dates_are_day_first() {
        assert_eq!(format_date("2026-12-30T10:00:00+00:00"), "30/12/2026");
        assert_eq!(format_date("ontem"), "ontem");
    }

    /// Runs an action failing `failures` times with `error`; returns the
    /// outcome, the number of calls and of confirmations.
    async fn run(failures: u32, error: &str, confirmed: bool) -> (Option<Result<(), String>>, u32, u32) {
        let (calls, asked) = (Cell::new(0), Cell::new(0));
        let out = retry_after_step_up(
            || {
                calls.set(calls.get() + 1);
                let fail = calls.get() <= failures;
                let error = wrapped(error);
                async move { if fail { Err(error) } else { Ok(()) } }
            },
            || {
                asked.set(asked.get() + 1);
                async move { confirmed }
            },
        )
        .await;
        (out, calls.get(), asked.get())
    }

    #[tokio::test]
    async fn a_step_up_retries_the_action_once() {
        assert_eq!(run(1, "step-up required", true).await, (Some(Ok(())), 2, 1));
        assert_eq!(run(0, "step-up required", true).await, (Some(Ok(())), 1, 0));
        assert_eq!(
            run(2, "step-up required", true).await,
            (Some(Err("Confirme de novo para continuar".into())), 2, 1)
        );
    }

    #[tokio::test]
    async fn giving_up_or_another_error_does_not_retry() {
        assert_eq!(run(1, "step-up required", false).await, (None, 1, 1));
        assert_eq!(
            run(1, "invalid code", true).await,
            (Some(Err("Código inválido".into())), 1, 0)
        );
    }
}
