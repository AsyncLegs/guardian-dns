use leptos::prelude::*;

#[component]
pub fn DomainList(
    #[prop(into)] title: String,
    items: ReadSignal<Vec<String>>,
    #[prop(into)] on_add: Callback<String>,
    #[prop(into)] on_remove: Callback<String>,
    #[prop(optional, into)] placeholder: String,
) -> impl IntoView {
    let (input, set_input) = signal(String::new());

    let handle_add = move |_| {
        let val = input.get_untracked();
        if !val.is_empty() {
            on_add.run(val);
            set_input.set(String::new());
        }
    };

    view! {
        <div class="section">
            <h2>{title.clone()}" " <span class="refresh-info">{move || format!("({})", items.get().len())}</span></h2>
            <div class="input-group">
                <input
                    type="text"
                    class="input"
                    placeholder={if placeholder.is_empty() { "Enter value...".to_string() } else { placeholder }}
                    prop:value={move || input.get()}
                    on:input=move |ev| set_input.set(event_target_value(&ev))
                    on:keydown=move |ev| {
                        if ev.key() == "Enter" {
                            let val = input.get_untracked();
                            if !val.is_empty() {
                                on_add.run(val);
                                set_input.set(String::new());
                            }
                        }
                    }
                />
                <button class="btn" on:click=handle_add>"Add"</button>
            </div>
            <div class="tag-list">
                {move || {
                    items.get().into_iter().map(|item| {
                        let item_clone = item.clone();
                        let on_rm = on_remove;
                        view! {
                            <span class="tag">
                                {item.clone()}
                                <button class="tag-remove" on:click=move |_| on_rm.run(item_clone.clone())>"x"</button>
                            </span>
                        }
                    }).collect::<Vec<_>>()
                }}
            </div>
        </div>
    }
}
