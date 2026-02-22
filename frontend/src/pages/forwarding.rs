use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::{Empty, AddForwardingRuleRequest, RemoveForwardingRuleRequest};
use crate::components::record_table::{RecordTable, TableRow};

#[component]
pub fn ForwardingPage() -> impl IntoView {
    let (rows, set_rows) = signal(Vec::<TableRow>::new());
    let (domain, set_domain) = signal(String::new());
    let (servers, set_servers) = signal(String::new());

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.list_forwarding_rules(Empty {}).await {
                let rules = resp.into_inner().rules;
                set_rows.set(rules.iter().map(|r| TableRow {
                    id: r.domain.clone(),
                    cells: vec![format!("*.{}", r.domain), r.servers.join(", ")],
                }).collect());
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let handle_add = move |_| {
        let d = domain.get_untracked();
        let s = servers.get_untracked();
        if d.is_empty() || s.is_empty() { return; }
        let server_list: Vec<String> = s.split(',').map(|x| x.trim().to_string()).collect();
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.add_forwarding_rule(AddForwardingRuleRequest {
                domain: d, servers: server_list,
            }).await;
        });
        set_domain.set(String::new());
        set_servers.set(String::new());
    };

    let on_remove = Callback::new(move |domain: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.remove_forwarding_rule(RemoveForwardingRuleRequest { domain }).await;
        });
    });

    view! {
        <RecordTable
            title="Conditional Forwarding Rules"
            headers=vec!["Domain Suffix".into(), "Upstream Servers".into()]
            rows=rows
            on_remove=on_remove
        >
            <div class="input-group">
                <input class="input" placeholder="local"
                    prop:value=move || domain.get()
                    on:input=move |ev| set_domain.set(event_target_value(&ev)) />
                <input class="input" placeholder="192.168.1.1:53,192.168.1.2:53"
                    prop:value=move || servers.get()
                    on:input=move |ev| set_servers.set(event_target_value(&ev)) />
                <button class="btn" on:click=handle_add>"Add"</button>
            </div>
        </RecordTable>
    }
}
