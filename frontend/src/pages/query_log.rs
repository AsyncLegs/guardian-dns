use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::QueryLogRequest;
use crate::components::badge::ActionBadge;

#[derive(Clone)]
struct LogEntry {
    timestamp: u64,
    domain: String,
    query_type: String,
    client_addr: String,
    action: String,
}

#[component]
pub fn QueryLogPage() -> impl IntoView {
    let (entries, set_entries) = signal(Vec::<LogEntry>::new());

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.get_query_log(QueryLogRequest { limit: 100 }).await {
                set_entries.set(resp.into_inner().entries.into_iter().map(|e| LogEntry {
                    timestamp: e.timestamp,
                    domain: e.domain,
                    query_type: e.query_type,
                    client_addr: e.client_addr,
                    action: e.action,
                }).collect());
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    view! {
        <div class="section">
            <h2>"Recent Queries " <span class="refresh-info">"(last 100, auto-refresh 5s)"</span></h2>
            <table>
                <thead>
                    <tr>
                        <th>"Time"</th>
                        <th>"Domain"</th>
                        <th>"Type"</th>
                        <th>"Client"</th>
                        <th>"Action"</th>
                    </tr>
                </thead>
                <tbody>
                    {move || {
                        let data = entries.get();
                        if data.is_empty() {
                            vec![view! { <tr><td colspan="5" class="empty">"No query log data"</td></tr> }.into_any()]
                        } else {
                            data.into_iter().map(|e| {
                                let time = format_time(e.timestamp);
                                view! {
                                    <tr>
                                        <td>{time}</td>
                                        <td>{e.domain}</td>
                                        <td>{e.query_type}</td>
                                        <td>{e.client_addr}</td>
                                        <td><ActionBadge action={e.action} /></td>
                                    </tr>
                                }.into_any()
                            }).collect::<Vec<_>>()
                        }
                    }}
                </tbody>
            </table>
        </div>
    }
}

fn format_time(ts: u64) -> String {
    let h = (ts % 86400) / 3600;
    let m = (ts % 3600) / 60;
    let s = ts % 60;
    format!("{:02}:{:02}:{:02}", h, m, s)
}
