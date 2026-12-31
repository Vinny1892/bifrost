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
use crate::components::two_factor::{
    clean_error, js_error, security_error, CodeForm, RecoveryCodes, TotpSecret, ALT_BUTTON, LINK, TEXT,
};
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
        self.stop(js_error(e));
    }
}

#[derive(Debug, PartialEq)]
pub(super) enum StepError {
    /// The pending login is gone: back to the password.
    Expired,
    Message(String),
}

/// What to tell the user about a failed second-factor or passkey call.
pub(super) fn step_error(raw: &str) -> StepError {
    match clean_error(raw).as_str() {
        // A used-up Enroll challenge leaves only "not authenticated".
        crate::api::LOGIN_EXPIRED | crate::api::NOT_AUTHENTICATED => StepError::Expired,
        _ => StepError::Message(security_error(raw)),
    }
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
                CodeForm { id: "l-code", email: email.clone(), code, recovery: recovery_input, busy: flow.busy, onsubmit: submit }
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
                TotpSecret { view }
                CodeForm { id: "l-code", email: email.clone(), code, recovery: false, busy: flow.busy, onsubmit: confirm }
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
    let nav = use_navigator();

    rsx! {
        div { class: "flex flex-col gap-6 mt-8",
            RecoveryCodes { codes }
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
