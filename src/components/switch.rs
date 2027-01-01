use dioxus::prelude::*;

const TRACK: &str = "relative inline-flex h-6 w-11 shrink-0 items-center rounded-full border p-[2px] cursor-pointer transition-colors disabled:opacity-50 disabled:cursor-not-allowed";
const KNOB: &str = "block h-[1.05rem] w-[1.05rem] rounded-full bg-[var(--text-bright)] shadow transition-transform";

#[component]
pub fn Switch(
    on: bool,
    label: String,
    #[props(default)] disabled: bool,
    onchange: EventHandler<bool>,
) -> Element {
    rsx! {
        button {
            r#type: "button",
            role: "switch",
            aria_checked: "{on}",
            aria_label: "{label}",
            disabled,
            class: if on { "{TRACK} bg-[var(--accent)] border-[var(--accent)]" } else { "{TRACK} bg-[var(--surface-2)] border-[var(--border-lit)]" },
            onclick: move |_| onchange.call(!on),
            span { class: if on { "{KNOB} translate-x-[1.2rem]" } else { "{KNOB} translate-x-0 opacity-60" } }
        }
    }
}
