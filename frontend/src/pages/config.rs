use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::{Empty, SetBlockModeRequest, SetUpstreamRequest};

#[component]
pub fn ConfigPage() -> impl IntoView {
    let (block_mode, set_block_mode) = signal("null".to_string());
    let (upstream, set_upstream) = signal(String::new());
    let (listen_udp, set_ludp) = signal(String::new());
    let (listen_tcp, set_ltcp) = signal(String::new());
    let (refresh_secs, set_refresh) = signal(0u64);
    let (msg, set_msg) = signal(String::new());

    let (new_mode, set_new_mode) = signal("null".to_string());
    let (new_upstream, set_new_upstream) = signal(String::new());

    // Fetch config
    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.get_config(Empty {}).await {
                let c = resp.into_inner();
                set_block_mode.set(c.block_mode);
                set_upstream.set(c.upstream_servers.join(", "));
                set_new_upstream.set(c.upstream_servers.join(", "));
                set_ludp.set(c.listen_udp);
                set_ltcp.set(c.listen_tcp);
                set_refresh.set(c.refresh_interval_secs);
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(10)).await;
        }
    });

    let apply_mode = move |_| {
        let mode = new_mode.get_untracked();
        spawn_local(async move {
            let mut client = create_client();
            match client.set_block_mode(SetBlockModeRequest { mode: mode.clone() }).await {
                Ok(_) => set_msg.set(format!("Block mode set to: {}", mode)),
                Err(e) => set_msg.set(format!("Error: {}", e.message())),
            }
        });
    };

    let apply_upstream = move |_| {
        let servers_str = new_upstream.get_untracked();
        let servers: Vec<String> = servers_str.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
        spawn_local(async move {
            let mut client = create_client();
            match client.set_upstream(SetUpstreamRequest { servers }).await {
                Ok(_) => set_msg.set("Upstream servers updated".to_string()),
                Err(e) => set_msg.set(format!("Error: {}", e.message())),
            }
        });
    };

    view! {
        <div class="section">
            <h2>"Configuration"</h2>
            <div class="info-row"><span class="info-label">"Listen UDP"</span><span class="info-value">{move || listen_udp.get()}</span></div>
            <div class="info-row"><span class="info-label">"Listen TCP"</span><span class="info-value">{move || listen_tcp.get()}</span></div>
            <div class="info-row"><span class="info-label">"Refresh Interval"</span><span class="info-value">{move || format!("{}s", refresh_secs.get())}</span></div>
            <div class="info-row"><span class="info-label">"Current Block Mode"</span><span class="info-value">{move || block_mode.get()}</span></div>
            <div class="info-row"><span class="info-label">"Current Upstream"</span><span class="info-value">{move || upstream.get()}</span></div>
        </div>

        <div class="section">
            <h2>"Change Block Mode"</h2>
            <div class="input-group">
                <select class="input"
                    prop:value=move || new_mode.get()
                    on:change=move |ev| set_new_mode.set(event_target_value(&ev))>
                    <option value="null">"null (0.0.0.0)"</option>
                    <option value="nxdomain">"nxdomain"</option>
                </select>
                <button class="btn" on:click=apply_mode>"Apply"</button>
            </div>
        </div>

        <div class="section">
            <h2>"Change Upstream Servers"</h2>
            <div class="input-group">
                <input class="input" placeholder="1.1.1.1:53, 8.8.8.8:53"
                    prop:value=move || new_upstream.get()
                    on:input=move |ev| set_new_upstream.set(event_target_value(&ev)) />
                <button class="btn" on:click=apply_upstream>"Apply"</button>
            </div>
        </div>

        <div class="refresh-info" style="margin-top:1rem">{move || msg.get()}</div>
    }
}
