//! Settings → Segurança: the signed-in user's second factors.

use dioxus::prelude::*;

use crate::api::{
    disable_totp, enroll_totp_begin, enroll_totp_confirm, passkey_register_finish,
    passkey_register_start, regenerate_recovery_codes, remove_passkey,
};
use crate::components::passkey;
use crate::components::step_up::StepUp;
use crate::components::two_factor::{
    clean_error, format_date, js_error, security_error, CodeForm, RecoveryCodes, TotpSecret, LINK, TEXT,
};
use crate::models::{SecurityStatus, TotpEnrollmentView};

use super::settings::{Status, BTN, BTN_DANGER, CARD, H2, INPUT, LABEL};

type Outcome = Option<Result<String, String>>;

#[component]
pub(super) fn SecuritySection(
    email: String,
    security: Resource<Result<SecurityStatus, ServerFnError>>,
) -> Element {
    let step_up = use_context::<StepUp>();
    let mut enrollment = use_signal(|| Option::<TotpEnrollmentView>::None);
    let mut code = use_signal(String::new);
    let mut codes = use_signal(Vec::<String>::new);
    let mut name = use_signal(String::new);
    let mut state = use_signal(|| Outcome::None);
    let mut busy = use_signal(|| false);
    // False on the server and on the first client render alike.
    let passkeys_here = use_resource(passkey::supported);

    // Marks an action as running; `false` if one already is.
    let mut start = move || {
        if *busy.peek() {
            return false;
        }
        busy.set(true);
        state.set(None);
        true
    };
    // Ends an action; `None` is a cancelled step-up.
    let mut finish = move |outcome: Outcome| {
        state.set(outcome);
        busy.set(false);
        security.restart();
    };

    let begin_totp = move |_| {
        if !start() {
            return;
        }
        spawn(async move {
            match step_up.run(enroll_totp_begin).await {
                Some(Ok(view)) => {
                    code.set(String::new());
                    enrollment.set(Some(view));
                    finish(None);
                }
                other => finish(other.and_then(Result::err).map(Err)),
            }
        });
    };

    let confirm_totp = move |value: String| {
        if !start() {
            return;
        }
        spawn(async move {
            match enroll_totp_confirm(value).await {
                Ok(result) => {
                    enrollment.set(None);
                    if !result.recovery_codes.is_empty() {
                        codes.set(result.recovery_codes);
                    }
                    finish(Some(Ok("App autenticador ativado".into())));
                }
                Err(e) => {
                    code.set(String::new());
                    let raw = e.to_string();
                    // The server dropped the pending secret: this QR is dead.
                    if clean_error(&raw) == "no totp enrollment pending" {
                        enrollment.set(None);
                    }
                    finish(Some(Err(security_error(&raw))));
                }
            }
        });
    };

    let disable = move |_| {
        if !start() {
            return;
        }
        spawn(async move {
            let result = step_up.run(disable_totp).await;
            if matches!(result, Some(Ok(()))) {
                codes.set(Vec::new());
            }
            finish(result.map(|r| r.map(|()| "App autenticador desativado".into())));
        });
    };

    let remove = move |id: String| {
        if !start() {
            return;
        }
        spawn(async move {
            let result = step_up.run(|| remove_passkey(id.clone())).await;
            if matches!(result, Some(Ok(()))) {
                codes.set(Vec::new());
            }
            finish(result.map(|r| r.map(|()| "Passkey removida".into())));
        });
    };

    let add_passkey = move |evt: Event<FormData>| {
        evt.prevent_default();
        if !start() {
            return;
        }
        let label = name.peek().trim().to_owned();
        spawn(async move {
            let started = match step_up.run(passkey_register_start).await {
                Some(Ok(started)) => started,
                other => return finish(other.and_then(Result::err).map(Err)),
            };
            let credential = match passkey::create(&started.options).await {
                Ok(credential) => credential,
                Err(e) => return finish(Some(Err(js_error(e).into()))),
            };
            match passkey_register_finish(started.challenge_id, label, credential).await {
                Ok(result) => {
                    name.set(String::new());
                    // The server drops a pending TOTP secret with a new passkey.
                    enrollment.set(None);
                    if !result.recovery_codes.is_empty() {
                        codes.set(result.recovery_codes);
                    }
                    finish(Some(Ok("Passkey adicionada".into())));
                }
                Err(e) => finish(Some(Err(security_error(&e.to_string())))),
            }
        });
    };

    let regenerate = move |_| {
        if !start() {
            return;
        }
        spawn(async move {
            match step_up.run(regenerate_recovery_codes).await {
                Some(Ok(new)) => {
                    codes.set(new);
                    finish(None);
                }
                other => finish(other.and_then(Result::err).map(Err)),
            }
        });
    };

    rsx! {
        div { class: CARD,
            h2 { class: H2, "Segurança" }

            match security.read().as_ref() {
                None => rsx! { span { class: TEXT, "Carregando…" } },
                Some(Err(e)) => rsx! { span { class: "text-[0.8rem] text-[var(--error)]", {security_error(&e.to_string())} } },
                Some(Ok(st)) => rsx! {
                    if st.required {
                        p { class: TEXT, "O administrador exige 2FA para a sua conta." }
                    }

                    // TOTP
                    div { class: "flex items-center justify-between gap-3",
                        div { class: "flex flex-col",
                            span { class: LABEL, "App autenticador" }
                            span { class: TEXT, if st.totp { "Ativo" } else { "Desativado" } }
                        }
                        if st.totp {
                            button { class: BTN_DANGER, r#type: "button", disabled: busy(), onclick: disable, "Desativar" }
                        } else if enrollment.read().is_none() {
                            button { class: BTN, r#type: "button", disabled: busy(), onclick: begin_totp, "Ativar app autenticador" }
                        }
                    }
                    if !st.totp {
                        if let Some(view) = enrollment() {
                            div { class: "flex flex-col gap-4",
                                TotpSecret { view }
                                CodeForm { id: "totp-enroll-code", email: email.clone(), code, recovery: false, busy, onsubmit: confirm_totp }
                                button { class: LINK, r#type: "button", onclick: move |_| enrollment.set(None), "Cancelar" }
                            }
                        }
                    }

                    // Passkeys
                    div { class: "flex flex-col gap-3 pt-4 border-t border-[var(--border)]",
                        span { class: LABEL, "Passkeys" }
                        if st.passkeys.is_empty() {
                            span { class: TEXT, "Nenhuma passkey." }
                        }
                        for key in st.passkeys.clone() {
                            div { key: "{key.id}", class: "flex items-center justify-between gap-3",
                                div { class: "flex flex-col",
                                    span { class: "text-[0.85rem] text-[var(--text-bright)]", "{key.name}" }
                                    span { class: "text-[0.7rem] text-[var(--text-muted)]",
                                        "criada em {format_date(&key.created_at)} · último uso: "
                                        {key.last_used_at.as_deref().map_or_else(|| "nunca".to_owned(), format_date)}
                                    }
                                }
                                button {
                                    class: BTN_DANGER,
                                    r#type: "button",
                                    disabled: busy(),
                                    onclick: {
                                        let id = key.id.clone();
                                        let mut remove = remove;
                                        move |_| remove(id.clone())
                                    },
                                    "Remover"
                                }
                            }
                        }
                        if passkeys_here() == Some(true) {
                            form { class: "flex gap-2", onsubmit: add_passkey,
                                input {
                                    class: INPUT,
                                    r#type: "text",
                                    placeholder: "1Password",
                                    // The server's limit, checked only after the
                                    // authenticator has saved the passkey.
                                    maxlength: "60",
                                    aria_label: "Nome da passkey",
                                    autocomplete: "off",
                                    value: "{name}",
                                    oninput: move |e| name.set(e.value()),
                                }
                                button { class: "{BTN} shrink-0", r#type: "submit", disabled: busy(), "Adicionar passkey" }
                            }
                        } else if passkeys_here() == Some(false) {
                            span { class: TEXT, "Passkeys não funcionam neste endereço ou navegador." }
                        }
                    }

                    // Recovery codes
                    if st.totp || !st.passkeys.is_empty() {
                        div { class: "flex items-center justify-between gap-3 pt-4 border-t border-[var(--border)]",
                            div { class: "flex flex-col",
                                span { class: LABEL, "Códigos de recuperação" }
                                span { class: TEXT, "Restam {st.recovery_left} códigos" }
                            }
                            button { class: BTN, r#type: "button", disabled: busy(), onclick: regenerate, "Gerar novos" }
                        }
                    }
                },
            }

            if !codes.read().is_empty() {
                div { class: "flex flex-col gap-4 pt-4 border-t border-[var(--border)]",
                    RecoveryCodes { codes: codes() }
                    button { class: LINK, r#type: "button", onclick: move |_| codes.set(Vec::new()), "Já guardei os códigos" }
                }
            }

            Status { state: state() }
        }
    }
}
