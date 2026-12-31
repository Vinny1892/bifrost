//! Login page — standalone full-screen, no navbar.

use dioxus::prelude::*;
use dioxus::document::eval;

use super::login_steps::{
    enter, step_error, Enroll, ErrorBox, Flow, Recovery, SecondFactor, Step, StepError,
};
use crate::api::{login_user, passkey_login_finish, passkey_login_start};
use crate::components::passkey::{self, JsError};
use crate::components::two_factor::{clean_error, ALT_BUTTON};
use crate::models::LoginStep;

/// Full-screen login page (outside the Navbar layout): the password, then
/// whatever second step the account needs; or a passkey alone.
///
/// On success: UI hints → `localStorage`, then `?next` or the home page.
#[component]
pub fn Login() -> Element {
    let mut email    = use_signal(String::new);
    let mut password = use_signal(String::new);
    let mut is_light = use_signal(|| false);
    let flow = Flow {
        step: use_signal(|| Step::Password),
        error: use_signal(|| None),
        busy: use_signal(|| false),
    };
    let mut passkeys_here = use_signal(|| false);
    // Bumped to tell a running autofill request that it is no longer wanted.
    let mut autofill = use_signal(|| 0_u64);
    let nav = use_navigator();

    // Runs after hydration: already signed in → leave; else see whether this
    // browser and address can use passkeys.
    use_effect(move || {
        #[cfg(target_arch = "wasm32")]
        if let Some(win) = web_sys::window() {
            let signed_in = win
                .local_storage()
                .ok()
                .flatten()
                .and_then(|s| s.get_item("bifrost-auth").ok().flatten())
                .is_some();
            if signed_in {
                let next = win
                    .location()
                    .search()
                    .ok()
                    .and_then(|q| crate::app::safe_next_path(&q))
                    .unwrap_or_else(|| "/".to_owned());
                let _ = win.location().replace(&next);
                return;
            }
        }
        spawn(async move { passkeys_here.set(passkey::supported().await) });
    });

    let mut disarm = move || {
        let next = *autofill.peek() + 1;
        autofill.set(next);
        passkey::abort_conditional();
    };

    // Passkeys in the e-mail field's autofill, while the password form is idle.
    let idle = use_memo(move || {
        passkeys_here() && !(flow.busy)() && *flow.step.read() == Step::Password
    });
    use_effect(move || {
        if !idle() {
            disarm();
            return;
        }
        let mine = *autofill.peek();
        spawn(async move {
            if !passkey::conditional_available().await {
                return;
            }
            // A round per ceremony: each is good for one attempt and 5 minutes.
            while *autofill.peek() == mine {
                let Ok(started) = passkey_login_start().await else {
                    return;
                };
                if *autofill.peek() != mine {
                    return;
                }
                let credential = match passkey::get(&started.options, true).await {
                    Ok(credential) => credential,
                    Err(JsError::Rearm) => continue,
                    Err(_) => return,
                };
                match passkey_login_finish(started.challenge_id, credential).await {
                    Ok(resp) => return enter(&resp.email, &resp.role, nav),
                    Err(e) => {
                        let mut error = flow.error;
                        if let StepError::Message(m) = step_error(&e.to_string()) {
                            error.set(Some(m));
                        }
                    }
                }
            }
        });
    });
    use_drop(passkey::abort_conditional);

    let sign_in_with_passkey = move |_| {
        if !flow.start() {
            return;
        }
        disarm();
        spawn(async move {
            let started = match passkey_login_start().await {
                Ok(started) => started,
                Err(e) => return flow.stop(passkey_message(&e)),
            };
            let credential = match passkey::get(&started.options, false).await {
                Ok(credential) => credential,
                Err(_) => return flow.stop("Não foi possível usar a passkey"),
            };
            match passkey_login_finish(started.challenge_id, credential).await {
                Ok(resp) => enter(&resp.email, &resp.role, nav),
                Err(e) => flow.stop(passkey_message(&e)),
            }
        });
    };

    // Restore saved theme on mount
    // Sync button icon with the theme already applied by THEME_INIT
    use_effect(move || {
        spawn(async move {
            let mut ev = eval("dioxus.send(localStorage.getItem('bifrost-theme')==='light');");
            if let Ok(light) = ev.recv::<bool>().await {
                is_light.set(light);
            }
        });
    });

    let toggle_theme = move |_| {
        let next = !*is_light.read();
        is_light.set(next);
        spawn(async move {
            let (set_theme, store_val) = if next {
                ("document.documentElement.setAttribute('data-theme','light')", "light")
            } else {
                ("document.documentElement.removeAttribute('data-theme')", "dark")
            };
            let js = format!(
                "const a=()=>{{ {set_theme}; localStorage.setItem('bifrost-theme','{store_val}'); }};\
                 document.startViewTransition ? document.startViewTransition(a) : a();"
            );
            let _ = eval(&js);
        });
    };

    let handle_submit = move |evt: Event<FormData>| {
        evt.prevent_default();

        let email_val = email.read().clone();
        let pass_val  = password.read().clone();

        if email_val.is_empty() || pass_val.is_empty() {
            let mut error = flow.error;
            error.set(Some("all fields are required".to_string()));
            return;
        }

        if !flow.start() {
            return;
        }
        disarm();

        spawn(async move {
            match login_user(email_val, pass_val).await {
                Ok(LoginStep::Session(resp)) => enter(&resp.email, &resp.role, nav),
                Ok(LoginStep::SecondFactor { email, totp, passkey }) => {
                    password.set(String::new());
                    flow.go(Step::SecondFactor { email, totp, passkey });
                }
                Ok(LoginStep::Enroll { email }) => {
                    password.set(String::new());
                    flow.go(Step::Enroll { email });
                }
                Err(e) => flow.stop(clean_error(&e.to_string())),
            }
        });
    };

    let is_loading = (flow.busy)();
    let step = (flow.step)();
    let (title, subtitle) = match step {
        Step::Password => ("AUTHENTICATE", "identity verification required"),
        Step::SecondFactor { .. } => ("SEGUNDO FATOR", "verificação em duas etapas"),
        Step::Enroll { .. } => ("ATIVAR 2FA", "segundo fator obrigatório"),
        Step::Recovery { .. } => ("RECUPERAÇÃO", "guarde seus códigos"),
    };

    rsx! {
        div { class: "relative min-h-screen flex flex-col items-center justify-center px-8 py-12 gap-6 overflow-hidden",

            // ── Theme toggle (top-right corner) ────────────────────────────
            button {
                class: "theme-toggle fixed top-[1.2rem] right-[1.5rem] z-10",
                onclick: toggle_theme,
                title: if *is_light.read() { "Switch to dark mode" } else { "Switch to light mode" },
                if *is_light.read() {
                    svg {
                        fill: "none", stroke: "currentColor",
                        view_box: "0 0 24 24", stroke_width: "2",
                        stroke_linecap: "round", stroke_linejoin: "round",
                        style: "width:17px;height:17px",
                        path { d: "M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z" }
                    }
                } else {
                    svg {
                        fill: "none", stroke: "currentColor",
                        view_box: "0 0 24 24", stroke_width: "2",
                        stroke_linecap: "round", stroke_linejoin: "round",
                        style: "width:17px;height:17px",
                        path { d: "M12 7a5 5 0 1 0 0 10 5 5 0 0 0 0-10z" }
                        path { d: "M12 1v2M12 21v2M4.22 4.22l1.42 1.42M18.36 18.36l1.42 1.42M1 12h2M21 12h2M4.22 19.78l1.42-1.42M18.36 5.64l1.42-1.42" }
                    }
                }
            }

            // ── Ambient signal rings ────────────────────────────────────────
            div { class: "login-ambient",
                div { class: "login-ring login-ring-1" }
                div { class: "login-ring login-ring-2" }
                div { class: "login-ring login-ring-3" }
            }

            // ── Brand mark (replaces navbar on the login page) ──────────────
            div { class: "flex items-center gap-0 z-[1] [animation:fade-up_0.35s_ease_both]",
                span { class: "login-brand-name", "BIFROST" }
                span { class: "navbar-brand-cursor" }
            }
            p { class: "text-[0.75rem] tracking-[0.2em] uppercase text-[var(--text-muted)] z-[1] [animation:fade-up_0.35s_ease_0.05s_both]", "P2P SECURE FILE TRANSFER" }

            // ── Card ───────────────────────────────────────────────────────
            div { class: "login-card",

                // Signal status row
                div { class: "flex items-center gap-[0.55rem] mb-[1.6rem]",
                    span { class: "w-[6px] h-[6px] rounded-full bg-[var(--accent)] shadow-[0_0_8px_var(--accent)] shrink-0" }
                    span { class: "text-[0.75rem] tracking-[0.2em] uppercase text-[var(--text-muted)]", "TRANSMISSION SECURED" }
                }

                h1 { class: "login-title", "{title}" }
                p  { class: "text-[0.85rem] text-[var(--text-muted)] tracking-[0.12em] uppercase mb-[0.2rem]", "{subtitle}" }

                match step {
                    Step::Password => rsx! {
                    form {
                        class: "flex flex-col gap-8 mt-8",
                        onsubmit: handle_submit,

                        div { class: "flex flex-col gap-[0.65rem] [animation:fade-up_0.4s_ease_0.12s_both]",
                            label { class: "text-[0.75rem] font-medium tracking-[0.2em] uppercase text-[var(--text-muted)]", r#for: "l-email", "EMAIL ADDRESS" }
                            input {
                                id: "l-email",
                                class: "login-input",
                                r#type: "email",
                                placeholder: "user@domain.com",
                                autocomplete: "username webauthn",
                                spellcheck: false,
                                value: "{email}",
                                oninput: move |e| email.set(e.value()),
                                disabled: is_loading,
                            }
                        }

                        div { class: "flex flex-col gap-[0.65rem] [animation:fade-up_0.4s_ease_0.2s_both]",
                            label { class: "text-[0.75rem] font-medium tracking-[0.2em] uppercase text-[var(--text-muted)]", r#for: "l-pass", "PASSPHRASE" }
                            input {
                                id: "l-pass",
                                class: "login-input",
                                r#type: "password",
                                placeholder: "············",
                                autocomplete: "current-password",
                                value: "{password}",
                                oninput: move |e| password.set(e.value()),
                                disabled: is_loading,
                            }
                        }

                        ErrorBox { message: flow.error }

                        button {
                            class: if is_loading { "login-btn login-btn--busy" } else { "login-btn" },
                            r#type: "submit",
                            disabled: is_loading,
                            span { class: "login-btn-content",
                                if is_loading {
                                    span { class: "login-spinner" }
                                    "AUTHENTICATING"
                                    span { class: "login-dots" }
                                } else {
                                    span { class: "login-btn-arrow", "▶" }
                                    "INITIATE CONNECTION"
                                }
                            }
                            span { class: "login-scanline" }
                        }
                    }

                        if passkeys_here() {
                            button {
                                class: "{ALT_BUTTON} mt-4",
                                r#type: "button",
                                disabled: is_loading,
                                onclick: sign_in_with_passkey,
                                "Entrar com passkey"
                            }
                        }
                    },
                    Step::SecondFactor { email, totp, passkey } => rsx! {
                        SecondFactor { flow, email, totp, has_passkey: passkey, passkeys_here: passkeys_here() }
                    },
                    Step::Enroll { email } => rsx! {
                        Enroll { flow, email, passkeys_here: passkeys_here() }
                    },
                    Step::Recovery { codes } => rsx! {
                        Recovery { flow, codes }
                    },
                }

                div { class: "mt-10 pt-[1.4rem] border-t border-[var(--border)] text-[0.68rem] tracking-[0.2em] uppercase text-[var(--text-muted)] opacity-45 text-center [animation:fade-up_0.4s_ease_0.35s_both]",
                    "BIFROST // SECURE FILE TRANSFER PROTOCOL"
                }
            }

            // ── Page footer ─────────────────────────────────────────────────
            footer { class: "text-[0.65rem] tracking-[0.18em] uppercase text-[var(--text-muted)] opacity-30 z-[1] [animation:fade-up_0.4s_ease_0.4s_both]",
                "© 2026 BIFROST"
            }
        }
    }
}

/// [`step_error`] for the passwordless path, where there is no step to leave.
fn passkey_message(e: &ServerFnError) -> String {
    match step_error(&e.to_string()) {
        StepError::Message(m) => m,
        StepError::Expired => "Login expirou, entre de novo".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use crate::components::two_factor::clean_error as clean;

    #[test]
    fn strips_dioxus_wrapper_and_details_suffix() {
        assert_eq!(
            clean("error running server function: invalid email or password (details: None)"),
            "invalid email or password",
        );
    }

    #[test]
    fn strips_server_fn_error_prefix() {
        assert_eq!(clean("ServerFnError: some error"), "some error");
    }

    #[test]
    fn passes_through_already_clean_message() {
        assert_eq!(clean("invalid email or password"), "invalid email or password");
    }

    #[test]
    fn strips_details_none_without_prefix() {
        assert_eq!(
            clean("service unavailable, please try again (details: None)"),
            "service unavailable, please try again",
        );
    }
}
