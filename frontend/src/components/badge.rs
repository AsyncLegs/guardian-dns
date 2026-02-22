use leptos::prelude::*;

#[component]
pub fn ActionBadge(#[prop(into)] action: String) -> impl IntoView {
    let class = format!("badge {}", action.to_lowercase());
    view! {
        <span class={class}>{action}</span>
    }
}
