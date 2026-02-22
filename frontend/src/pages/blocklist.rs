use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::{Empty, AddSourceRequest, RemoveSourceRequest};
use crate::components::record_table::{RecordTable, TableRow};
use crate::components::toast::{show_toast, ToastKind};

#[component]
pub fn BlocklistPage() -> impl IntoView {
    let (rows, set_rows) = signal(Vec::<TableRow>::new());
    let (name, set_name) = signal(String::new());
    let (url, set_url) = signal(String::new());
    let (fmt, set_fmt) = signal("auto".to_string());

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.list_sources(Empty {}).await {
                set_rows.set(resp.into_inner().sources.iter().map(|s| TableRow {
                    id: s.name.clone(),
                    cells: vec![s.name.clone(), s.format.clone(), s.url.clone()],
                }).collect());
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(10)).await;
        }
    });

    let handle_add = move |_| {
        let n = name.get_untracked();
        let u = url.get_untracked();
        let f = fmt.get_untracked();
        if n.is_empty() || u.is_empty() { return; }
        spawn_local(async move {
            let mut client = create_client();
            match client.add_source(AddSourceRequest { name: n.clone(), url: u, format: f }).await {
                Ok(_) => show_toast(format!("Added source: {n}"), ToastKind::Success),
                Err(e) => show_toast(format!("Error: {}", e.message()), ToastKind::Error),
            }
        });
        set_name.set(String::new());
        set_url.set(String::new());
    };

    let on_remove = Callback::new(move |name: String| {
        spawn_local(async move {
            let mut client = create_client();
            match client.remove_source(RemoveSourceRequest { name: name.clone() }).await {
                Ok(_) => show_toast(format!("Removed source: {name}"), ToastKind::Success),
                Err(e) => show_toast(format!("Error: {}", e.message()), ToastKind::Error),
            }
        });
    });

    let handle_update = move |_| {
        show_toast("Updating blocklist...".to_string(), ToastKind::Info);
        spawn_local(async move {
            let mut client = create_client();
            match client.force_update(Empty {}).await {
                Ok(resp) => {
                    let r = resp.into_inner();
                    show_toast(format!("Updated: {} sources, {} domains", r.sources_fetched, r.total_domains), ToastKind::Success);
                }
                Err(e) => show_toast(format!("Error: {}", e.message()), ToastKind::Error),
            }
        });
    };

    view! {
        <RecordTable
            title="Blocklist Sources"
            headers=vec!["Name".into(), "Format".into(), "URL".into()]
            rows=rows
            on_remove=on_remove
        >
            <div class="input-group">
                <input class="input input-sm" placeholder="Name"
                    prop:value=move || name.get()
                    on:input=move |ev| set_name.set(event_target_value(&ev)) />
                <select class="input input-sm"
                    prop:value=move || fmt.get()
                    on:change=move |ev| set_fmt.set(event_target_value(&ev))>
                    <option value="auto">"auto"</option>
                    <option value="hosts">"hosts"</option>
                    <option value="domains">"domains"</option>
                    <option value="abp">"abp"</option>
                </select>
                <input class="input" placeholder="https://example.com/blocklist.txt"
                    prop:value=move || url.get()
                    on:input=move |ev| set_url.set(event_target_value(&ev)) />
                <button class="btn" on:click=handle_add>"Add"</button>
            </div>
        </RecordTable>

        <div class="section">
            <h2>"Force Update"</h2>
            <button class="btn" on:click=handle_update>"Trigger Blocklist Update"</button>
        </div>
    }
}
