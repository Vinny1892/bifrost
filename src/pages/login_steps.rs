//! What the login page shows after the password: the second factor, the forced
//! enrolment and the recovery codes.

use dioxus::prelude::*;
use dioxus::router::Navigator;

use crate::api::{
    enroll_totp_begin, enroll_totp_confirm, get_session_user, passkey_factor_finish,
    passkey_factor_start, passkey_register_finish, passkey_register_start, verify_second_factor,
};
use crate::app::Route;
use crate::components::passkey::{self, JsError};
use crate::models::{EnrollResult, Role, TotpEnrollmentView};

/// Where the login is.
#[derive(Clone, PartialEq)]
pub(super) enum Step {
    Password,
    SecondFactor { email: String, totp: bool, passkey: bool },
    Enroll { email: String },
    Recovery { codes: Vec<String> },
}

/// Signals every step shares.
#[derive(Clone, Copy, PartialEq)]
pub(super) struct Flow {
    pub step: Signal<Step>,
    pub error: Signal<Option<String>>,
    pub busy: Signal<bool>,
}

impl Flow {
    /// Marks a request as running; `false` if one already is.
    pub fn start(mut self) -> bool {
        if *self.busy.peek() {
            return false;
        }
        self.busy.set(true);
        self.error.set(None);
        true
    }

    pub fn stop(mut self, error: impl Into<String>) {
        self.error.set(Some(error.into()));
        self.busy.set(false);
    }

    pub fn go(mut self, step: Step) {
        self.error.set(None);
        self.busy.set(false);
        self.step.set(step);
    }

    /// Shows a server error, going back to the password if the login is gone.
    fn fail(self, e: ServerFnError) {
        match step_error(&e.to_string()) {
            StepError::Expired => {
                self.go(Step::Password);
                self.stop("Login expirou, entre de novo");
            }
            StepError::Message(m) => self.stop(m),
        }
    }

    fn fail_js(self, e: JsError) {
        self.stop(match e {
            JsError::Cancelled | JsError::Rearm => "Pedido de passkey cancelado",
            JsError::AlreadyRegistered => "Este autenticador já tem uma passkey desta conta",
            JsError::Failed => "Não foi possível usar a passkey",
        });
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum StepError {
    /// The pending login is gone: back to the password.
    Expired,
    Message(String),
}

/// A server error without the wrapper Dioxus puts around it.
pub(super) fn clean_error(raw: &str) -> String {
    raw.strip_prefix("error running server function: ")
        .or_else(|| raw.strip_prefix("ServerFnError: "))
        .unwrap_or(raw)
        .trim_end_matches(" (details: None)")
        .to_string()
}

/// What to tell the user about a failed second-factor or passkey call.
pub(super) fn step_error(raw: &str) -> StepError {
    let message = clean_error(raw);
    let copy = match message.as_str() {
        // A used-up Enroll challenge leaves only "not authenticated".
        crate::api::LOGIN_EXPIRED | crate::api::NOT_AUTHENTICATED => return StepError::Expired,
        crate::api::INVALID_CODE => "Código inválido",
        "passkey verification failed" => "Não foi possível confirmar a passkey",
        "passkeys unavailable on this host" => "Passkeys não funcionam neste endereço",
        m if m.starts_with("too many") => "Muitas tentativas, aguarde",
        _ => return StepError::Message(message),
    };
    StepError::Message(copy.to_owned())
}

/// Keeps the UI hints (never secrets: the session is an HttpOnly cookie) and
/// leaves for the link that sent the user here, else home.
pub(super) fn enter(email: &str, role: &Role, nav: Navigator) {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(win) = web_sys::window() {
            if let Some(storage) = win.local_storage().ok().flatten() {
                let _ = storage.set_item("bifrost-auth", "1");
                let _ = storage.set_item("bifrost-role", role.as_str());
                let _ = storage.set_item("bifrost-email", email);
            }
            // Server routes like /share/… need a full navigation.
            let next = win
                .location()
                .search()
                .ok()
                .and_then(|q| crate::app::safe_next_path(&q));
            if let Some(next) = next {
                let _ = win.location().replace(&next);
                return;
            }
        }
    }
    let _ = (email, role);
    nav.push(Route::Home {});
}

/// [`enter`] after an enrolment, which does not say who signed in.
async fn enter_session(flow: Flow, nav: Navigator) {
    match get_session_user().await {
        Ok(user) => enter(&user.email, &user.role, nav),
        Err(e) => flow.fail(e),
    }
}

const LABEL: &str = "text-[0.75rem] font-medium tracking-[0.2em] uppercase text-[var(--text-muted)]";
const LINK: &str = "bg-transparent border-0 p-0 cursor-pointer text-left text-[0.75rem] tracking-[0.12em] uppercase text-[var(--text-muted)] hover:text-[var(--accent)] underline";
pub(super) const ALT_BUTTON: &str = "w-full py-4 px-6 bg-transparent border border-[var(--border)] rounded-[var(--radius)] cursor-pointer text-[0.8rem] tracking-[0.2em] uppercase text-[var(--text)] hover:border-[var(--accent)] hover:text-[var(--accent)] disabled:opacity-60 disabled:cursor-not-allowed";
const TEXT: &str = "text-[0.85rem] text-[var(--text-muted)] leading-relaxed";

#[component]
pub(super) fn ErrorBox(message: Signal<Option<String>>) -> Element {
    let Some(message) = message() else {
        return rsx! {};
    };
    rsx! {
        div { class: "login-error", role: "alert",
            svg {
                view_box: "0 0 16 16",
                fill: "none",
                stroke: "currentColor",
                stroke_width: "1.5",
                style: "width:15px;height:15px;flex-shrink:0;margin-top:1px",
                circle { cx: "8", cy: "8", r: "7" }
                path { d: "M8 5v3M8 10.5v.5" }
            }
            span { "{message}" }
        }
    }
}

/// The code input, with the e-mail beside it so password managers know which
/// account's code to fill.
#[component]
fn CodeForm(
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
                label { class: LABEL, r#for: "l-code",
                    if recovery { "Código de recuperação" } else { "Código de 6 dígitos" }
                }
                // Two elements, so no attribute of one survives on the other.
                if recovery {
                    input {
                        id: "l-code",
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
                        id: "l-code",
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

/// Finishes a password login with a code, a recovery code or a passkey.
#[component]
pub(super) fn SecondFactor(
    flow: Flow,
    email: String,
    totp: bool,
    has_passkey: bool,
    /// Passkeys work in this browser on this address.
    passkeys_here: bool,
) -> Element {
    let mut recovery = use_signal(|| false);
    let mut code = use_signal(String::new);
    let nav = use_navigator();
    let use_passkey = has_passkey && passkeys_here;
    // Without TOTP (or a usable passkey) only a recovery code can be typed.
    let show_code = totp || recovery() || !use_passkey;
    let recovery_input = recovery() || !totp;

    let submit = move |value: String| {
        if !flow.start() {
            return;
        }
        spawn(async move {
            match verify_second_factor(value).await {
                Ok(resp) => enter(&resp.email, &resp.role, nav),
                Err(e) => {
                    code.set(String::new());
                    flow.fail(e);
                }
            }
        });
    };

    let with_passkey = move |_| {
        if !flow.start() {
            return;
        }
        // A failed ceremony is used up: every click starts a new one.
        spawn(async move {
            let options = match passkey_factor_start().await {
                Ok(options) => options,
                Err(e) => return flow.fail(e),
            };
            let credential = match passkey::get(&options, false).await {
                Ok(credential) => credential,
                Err(e) => return flow.fail_js(e),
            };
            match passkey_factor_finish(credential).await {
                Ok(resp) => enter(&resp.email, &resp.role, nav),
                Err(e) => flow.fail(e),
            }
        });
    };

    rsx! {
        div { class: "flex flex-col gap-6 mt-8",
            p { class: TEXT, "Confirme que é você: {email}" }
            if has_passkey && !passkeys_here {
                p { class: TEXT, "Passkeys não funcionam neste endereço ou navegador." }
            }
            if use_passkey {
                button { class: ALT_BUTTON, r#type: "button", disabled: (flow.busy)(), onclick: with_passkey, "Usar passkey" }
            }
            if show_code {
                CodeForm { email: email.clone(), code, recovery: recovery_input, busy: flow.busy, onsubmit: submit }
            }
            ErrorBox { message: flow.error }
            div { class: "flex flex-wrap justify-between gap-4",
                if totp {
                    button {
                        class: LINK,
                        r#type: "button",
                        onclick: move |_| {
                            code.set(String::new());
                            recovery.toggle();
                        },
                        if recovery() { "Usar código do app" } else { "Usar código de recuperação" }
                    }
                } else if use_passkey && !recovery() {
                    button { class: LINK, r#type: "button", onclick: move |_| recovery.set(true), "Usar código de recuperação" }
                }
                button { class: LINK, r#type: "button", onclick: move |_| flow.go(Step::Password), "Voltar" }
            }
        }
    }
}

/// The first second factor, when the account must have one to sign in.
#[component]
pub(super) fn Enroll(flow: Flow, email: String, passkeys_here: bool) -> Element {
    let mut enrollment = use_signal(|| Option::<TotpEnrollmentView>::None);
    let mut code = use_signal(String::new);
    let mut copied = use_signal(|| Option::<bool>::None);
    let nav = use_navigator();

    let done = move |result: EnrollResult| {
        if result.recovery_codes.is_empty() {
            spawn(enter_session(flow, nav));
        } else {
            flow.go(Step::Recovery { codes: result.recovery_codes });
        }
    };

    let add_passkey = move |_| {
        if !flow.start() {
            return;
        }
        // A failed ceremony is used up: every click starts a new one.
        spawn(async move {
            let started = match passkey_register_start().await {
                Ok(started) => started,
                Err(e) => return flow.fail(e),
            };
            let credential = match passkey::create(&started.options).await {
                Ok(credential) => credential,
                Err(e) => return flow.fail_js(e),
            };
            match passkey_register_finish(started.challenge_id, String::new(), credential).await {
                Ok(result) => done(result),
                Err(e) => flow.fail(e),
            }
        });
    };

    let configure_app = move |_| {
        if !flow.start() {
            return;
        }
        spawn(async move {
            match enroll_totp_begin().await {
                Ok(view) => {
                    enrollment.set(Some(view));
                    copied.set(None);
                    let mut busy = flow.busy;
                    busy.set(false);
                }
                Err(e) => flow.fail(e),
            }
        });
    };

    let confirm = move |value: String| {
        if !flow.start() {
            return;
        }
        spawn(async move {
            match enroll_totp_confirm(value).await {
                Ok(result) => done(result),
                Err(e) => {
                    code.set(String::new());
                    flow.fail(e);
                }
            }
        });
    };

    rsx! {
        div { class: "flex flex-col gap-6 mt-8",
            p { class: TEXT, "Seu administrador exige 2FA. Adicione um segundo fator para entrar como {email}." }
            if passkeys_here {
                button { class: ALT_BUTTON, r#type: "button", disabled: (flow.busy)(), onclick: add_passkey, "Adicionar passkey" }
            }
            if let Some(view) = enrollment() {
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
                            let secret = view.secret.clone();
                            spawn(async move { copied.set(Some(passkey::copy(secret).await)) });
                        },
                        match copied() {
                            Some(true) => "Copiado",
                            Some(false) => "Não foi possível copiar",
                            None => "Copiar",
                        }
                    }
                }
                CodeForm { email: email.clone(), code, recovery: false, busy: flow.busy, onsubmit: confirm }
            } else {
                button { class: ALT_BUTTON, r#type: "button", disabled: (flow.busy)(), onclick: configure_app, "Configurar app autenticador" }
            }
            ErrorBox { message: flow.error }
            button { class: LINK, r#type: "button", onclick: move |_| flow.go(Step::Password), "Voltar" }
        }
    }
}

/// The recovery codes, shown this once.
#[component]
pub(super) fn Recovery(flow: Flow, codes: Vec<String>) -> Element {
    let mut copied = use_signal(|| Option::<bool>::None);
    let nav = use_navigator();
    let all = codes.join("\n");

    rsx! {
        div { class: "flex flex-col gap-6 mt-8",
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
                    spawn(async move { copied.set(Some(passkey::copy(all).await)) });
                },
                match copied() {
                    Some(true) => "Copiados",
                    Some(false) => "Não foi possível copiar",
                    None => "Copiar todos",
                }
            }
            ErrorBox { message: flow.error }
            button {
                class: "login-btn",
                r#type: "button",
                disabled: (flow.busy)(),
                onclick: move |_| {
                    if flow.start() {
                        spawn(enter_session(flow, nav));
                    }
                },
                span { class: "login-btn-content", "Continuar" }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(raw: &str) -> String {
        match step_error(&format!("error running server function: {raw} (details: None)")) {
            StepError::Message(m) => m,
            StepError::Expired => "EXPIRED".to_owned(),
        }
    }

    #[test]
    fn server_errors_become_portuguese_copy() {
        assert_eq!(message("invalid code"), "Código inválido");
        assert_eq!(message("passkey verification failed"), "Não foi possível confirmar a passkey");
        assert_eq!(message("too many failed attempts, try again in 15 minutes"), "Muitas tentativas, aguarde");
        assert_eq!(message("internal error, please try again"), "internal error, please try again");
    }

    #[test]
    fn a_dead_login_goes_back_to_the_password() {
        assert_eq!(message("login expired"), "EXPIRED");
        // A used-up Enroll challenge leaves no session either.
        assert_eq!(message("not authenticated"), "EXPIRED");
    }
}
