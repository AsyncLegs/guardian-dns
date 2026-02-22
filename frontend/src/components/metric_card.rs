use leptos::prelude::*;

#[component]
pub fn MetricCard(
    #[prop(into)] title: String,
    value: ReadSignal<String>,
    #[prop(into)] color_class: String,
) -> impl IntoView {
    view! {
        <div class="card">
            <h3>{title}</h3>
            <div class={format!("value {}", color_class)}>
                {move || value.get()}
            </div>
        </div>
    }
}
