use leptos::prelude::*;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = localStorage, js_name = getItem)]
    fn local_storage_get(key: &str) -> Option<String>;
    #[wasm_bindgen(js_namespace = localStorage, js_name = setItem)]
    fn local_storage_set(key: &str, value: &str);
}

fn get_initial_theme() -> String {
    local_storage_get("theme").unwrap_or_else(|| "dark".to_string())
}

fn apply_theme(theme: &str) {
    if let Some(window) = web_sys::window() {
        if let Some(doc) = window.document() {
            if let Some(body) = doc.body() {
                let _ = body.set_class_name(&format!("theme-{theme}"));
            }
        }
    }
    local_storage_set("theme", theme);
}

#[component]
pub fn ThemeToggle() -> impl IntoView {
    let initial = get_initial_theme();
    apply_theme(&initial);
    let (theme, set_theme) = signal(initial);

    let toggle = move |_| {
        let new_theme = if theme.get_untracked() == "dark" {
            "light".to_string()
        } else {
            "dark".to_string()
        };
        apply_theme(&new_theme);
        set_theme.set(new_theme);
    };

    view! {
        <button class="theme-toggle" on:click=toggle>
            {move || if theme.get() == "dark" { "Light Mode" } else { "Dark Mode" }}
        </button>
    }
}
