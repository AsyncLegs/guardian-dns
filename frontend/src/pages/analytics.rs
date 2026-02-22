use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::Empty;
use crate::components::bar_chart::{BarChart, ChartBucket};
use crate::components::loading::LoadingSpinner;

#[derive(Clone)]
struct DomainStat {
    domain: String,
    count: u64,
}

#[derive(Clone)]
struct ClientStat {
    client: String,
    name: String,
    count: u64,
}

#[component]
pub fn AnalyticsPage() -> impl IntoView {
    let (loaded, set_loaded) = signal(false);
    let (chart_data, set_chart) = signal(Vec::<ChartBucket>::new());
    let (top_blocked, set_blocked) = signal(Vec::<DomainStat>::new());
    let (top_clients, set_clients) = signal(Vec::<ClientStat>::new());
    let (total_q, set_total) = signal(0u64);
    let (total_b, set_total_b) = signal(0u64);

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.get_analytics(Empty {}).await {
                let a = resp.into_inner();
                set_total.set(a.total_queries);
                set_total_b.set(a.total_blocked);
                set_chart.set(a.queries_over_time.iter().map(|b| {
                    let hour = (b.timestamp % 86400) / 3600;
                    ChartBucket {
                        label: format!("{}:00", hour),
                        total: b.total,
                        blocked: b.blocked,
                    }
                }).collect());
                set_blocked.set(a.top_blocked_domains.iter().map(|d| DomainStat {
                    domain: d.domain.clone(), count: d.count,
                }).collect());
                set_clients.set(a.top_clients.iter().map(|c| ClientStat {
                    client: c.client.clone(), name: c.name.clone(), count: c.count,
                }).collect());
                set_loaded.set(true);
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(10)).await;
        }
    });

    view! {
        {move || if !loaded.get() {
            view! { <LoadingSpinner /> }.into_any()
        } else {
            view! {
                <div class="grid">
                    <div class="card"><h3>"Total Queries"</h3><div class="value blue">{move || total_q.get().to_string()}</div></div>
                    <div class="card"><h3>"Total Blocked"</h3><div class="value red">{move || total_b.get().to_string()}</div></div>
                </div>

                <div class="section">
                    <h2>"Queries Over Time " <span class="refresh-info">"(last 24h)"</span></h2>
                    <BarChart data=chart_data />
                </div>

                <div class="grid" style="grid-template-columns:1fr 1fr">
                    <div class="section">
                        <h2>"Top Blocked Domains"</h2>
                        <table>
                            <thead><tr><th>"#"</th><th>"Domain"</th><th>"Count"</th></tr></thead>
                            <tbody>
                                {move || {
                                    let data = top_blocked.get();
                                    if data.is_empty() {
                                        vec![view! { <tr><td colspan="3" class="empty">"No blocked domains"</td></tr> }.into_any()]
                                    } else {
                                        data.iter().enumerate().map(|(i, d)| {
                                            view! {
                                                <tr>
                                                    <td><span class="rank">{(i + 1).to_string()}</span></td>
                                                    <td>{d.domain.clone()}</td>
                                                    <td>{d.count.to_string()}</td>
                                                </tr>
                                            }.into_any()
                                        }).collect::<Vec<_>>()
                                    }
                                }}
                            </tbody>
                        </table>
                    </div>
                    <div class="section">
                        <h2>"Top Clients"</h2>
                        <table>
                            <thead><tr><th>"#"</th><th>"Client"</th><th>"Queries"</th></tr></thead>
                            <tbody>
                                {move || {
                                    let data = top_clients.get();
                                    if data.is_empty() {
                                        vec![view! { <tr><td colspan="3" class="empty">"No client data"</td></tr> }.into_any()]
                                    } else {
                                        data.iter().enumerate().map(|(i, c)| {
                                            let display = if c.name.is_empty() {
                                                c.client.clone()
                                            } else {
                                                format!("{} ({})", c.name, c.client)
                                            };
                                            view! {
                                                <tr>
                                                    <td><span class="rank">{(i + 1).to_string()}</span></td>
                                                    <td>{display}</td>
                                                    <td>{c.count.to_string()}</td>
                                                </tr>
                                            }.into_any()
                                        }).collect::<Vec<_>>()
                                    }
                                }}
                            </tbody>
                        </table>
                    </div>
                </div>
            }.into_any()
        }}
    }
}
