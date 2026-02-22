use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::Empty;
use crate::components::metric_card::MetricCard;
use crate::components::loading::LoadingSpinner;

#[component]
pub fn DashboardPage() -> impl IntoView {
    let (loaded, set_loaded) = signal(false);
    let (total, set_total) = signal("-".to_string());
    let (blocked, set_blocked) = signal("-".to_string());
    let (cached, set_cached) = signal("-".to_string());
    let (forwarded, set_forwarded) = signal("-".to_string());
    let (pct, set_pct) = signal("-".to_string());
    let (avg_latency, set_avg_latency) = signal("-".to_string());

    let (version, set_version) = signal(String::new());
    let (uptime, set_uptime) = signal("-".to_string());
    let (block_mode, set_block_mode) = signal("-".to_string());
    let (bl_size, set_bl_size) = signal("-".to_string());
    let (cache_size, set_cache_size) = signal("-".to_string());
    let (upstream, set_upstream) = signal("-".to_string());

    spawn_local(async move {
        loop {
            let mut client = create_client();

            if let Ok(resp) = client.get_metrics(Empty {}).await {
                let m = resp.into_inner();
                set_total.set(format_num(m.total_queries));
                set_blocked.set(format_num(m.blocked_queries));
                set_cached.set(format_num(m.cached_queries));
                set_forwarded.set(format_num(m.forwarded_queries));
                set_pct.set(format!("{:.1}%", m.blocked_percentage));
                set_avg_latency.set(format!("{:.2}ms", m.avg_latency_ms));
                set_loaded.set(true);
            }

            if let Ok(resp) = client.get_status(Empty {}).await {
                let s = resp.into_inner();
                set_version.set(format!("v{}", s.version));
                set_uptime.set(format_uptime(s.uptime_secs));
                set_block_mode.set(s.block_mode);
                set_bl_size.set(format_num(s.blocklist_size));
                set_cache_size.set(format_num(s.cache_size));
                set_upstream.set(s.upstream_servers.join(", "));
            }

            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    view! {
        {move || if !loaded.get() {
            view! { <LoadingSpinner /> }.into_any()
        } else {
            view! {
                <div class="grid">
                    <MetricCard title="Total Queries" value=total color_class="blue" />
                    <MetricCard title="Blocked" value=blocked color_class="red" />
                    <MetricCard title="Cached" value=cached color_class="green" />
                    <MetricCard title="Forwarded" value=forwarded color_class="" />
                    <MetricCard title="Blocked %" value=pct color_class="yellow" />
                    <MetricCard title="Avg Latency" value=avg_latency color_class="blue" />
                </div>

                <div class="grid" style="grid-template-columns:1fr 1fr">
                    <div class="section">
                        <h2>"Server Info " <span class="refresh-info">{move || version.get()}</span></h2>
                        <div class="info-row"><span class="info-label">"Uptime"</span><span class="info-value">{move || uptime.get()}</span></div>
                        <div class="info-row"><span class="info-label">"Block Mode"</span><span class="info-value">{move || block_mode.get()}</span></div>
                        <div class="info-row"><span class="info-label">"Blocklist Size"</span><span class="info-value">{move || bl_size.get()}</span></div>
                        <div class="info-row"><span class="info-label">"Cache Size"</span><span class="info-value">{move || cache_size.get()}</span></div>
                        <div class="info-row"><span class="info-label">"Upstream"</span><span class="info-value">{move || upstream.get()}</span></div>
                    </div>
                </div>
            }.into_any()
        }}
    }
}

fn format_num(n: u64) -> String {
    if n >= 1_000_000 {
        format!("{:.1}M", n as f64 / 1_000_000.0)
    } else if n >= 1_000 {
        format!("{:.1}K", n as f64 / 1_000.0)
    } else {
        n.to_string()
    }
}

fn format_uptime(secs: u64) -> String {
    let d = secs / 86400;
    let h = (secs % 86400) / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if d > 0 {
        format!("{}d {}h {}m", d, h, m)
    } else if h > 0 {
        format!("{}h {}m {}s", h, m, s)
    } else {
        format!("{}m {}s", m, s)
    }
}
