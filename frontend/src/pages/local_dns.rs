use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::{Empty, AddLocalRecordRequest, RemoveLocalRecordRequest};
use crate::components::record_table::{RecordTable, TableRow};

#[component]
pub fn LocalDnsPage() -> impl IntoView {
    let (rows, set_rows) = signal(Vec::<TableRow>::new());
    let (domain, set_domain) = signal(String::new());
    let (rtype, set_rtype) = signal("A".to_string());
    let (value, set_value) = signal(String::new());
    let (ttl, set_ttl) = signal("300".to_string());

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.list_local_records(Empty {}).await {
                let records = resp.into_inner().records;
                set_rows.set(records.iter().map(|r| TableRow {
                    id: format!("{}:{}", r.domain, r.record_type),
                    cells: vec![r.domain.clone(), r.record_type.clone(), r.value.clone(), format!("{}s", r.ttl)],
                }).collect());
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let handle_add = move |_| {
        let d = domain.get_untracked();
        let t = rtype.get_untracked();
        let v = value.get_untracked();
        let ttl_val: u32 = ttl.get_untracked().parse().unwrap_or(300);
        if d.is_empty() || v.is_empty() { return; }
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.add_local_record(AddLocalRecordRequest {
                domain: d, record_type: t, value: v, ttl: ttl_val,
            }).await;
        });
        set_domain.set(String::new());
        set_value.set(String::new());
    };

    let on_remove = Callback::new(move |id: String| {
        let parts: Vec<&str> = id.splitn(2, ':').collect();
        if parts.len() == 2 {
            let domain = parts[0].to_string();
            let rtype = parts[1].to_string();
            spawn_local(async move {
                let mut client = create_client();
                let _ = client.remove_local_record(RemoveLocalRecordRequest {
                    domain, record_type: rtype,
                }).await;
            });
        }
    });

    view! {
        <RecordTable
            title="Local DNS Records"
            headers=vec!["Domain".into(), "Type".into(), "Value".into(), "TTL".into()]
            rows=rows
            on_remove=on_remove
        >
            <div class="input-group">
                <input class="input" placeholder="myserver.home"
                    prop:value=move || domain.get()
                    on:input=move |ev| set_domain.set(event_target_value(&ev)) />
                <select class="input input-sm"
                    prop:value=move || rtype.get()
                    on:change=move |ev| set_rtype.set(event_target_value(&ev))>
                    <option value="A">"A"</option>
                    <option value="AAAA">"AAAA"</option>
                    <option value="CNAME">"CNAME"</option>
                </select>
                <input class="input" placeholder="192.168.1.100"
                    prop:value=move || value.get()
                    on:input=move |ev| set_value.set(event_target_value(&ev)) />
                <input class="input input-sm" placeholder="TTL"
                    prop:value=move || ttl.get()
                    on:input=move |ev| set_ttl.set(event_target_value(&ev)) />
                <button class="btn" on:click=handle_add>"Add"</button>
            </div>
        </RecordTable>
    }
}
