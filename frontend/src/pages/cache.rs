use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::Empty;

#[component]
pub fn CachePage() -> impl IntoView {
    let (entries, set_entries) = signal(0u64);
    let (msg, set_msg) = signal(String::new());

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.get_cache_stats(Empty {}).await {
                set_entries.set(resp.into_inner().entries);
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let flush = move |_| {
        spawn_local(async move {
            let mut client = create_client();
            match client.flush_cache(Empty {}).await {
                Ok(_) => set_msg.set("Cache flushed".to_string()),
                Err(e) => set_msg.set(format!("Error: {}", e.message())),
            }
        });
    };

    view! {
        <div class="section">
            <h2>"Cache"</h2>
            <div class="info-row">
                <span class="info-label">"Cache Entries"</span>
                <span class="info-value">{move || entries.get().to_string()}</span>
            </div>
            <div style="margin-top:1rem">
                <button class="btn btn-danger" on:click=flush>"Flush Cache"</button>
                <span class="refresh-info" style="margin-left:1rem">{move || msg.get()}</span>
            </div>
        </div>
    }
}
