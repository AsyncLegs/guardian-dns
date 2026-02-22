use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::{Empty, DomainRequest};
use crate::components::domain_list::DomainList;

#[component]
pub fn ListsPage() -> impl IntoView {
    let (allowlist, set_allowlist) = signal(Vec::<String>::new());
    let (denylist, set_denylist) = signal(Vec::<String>::new());

    // Initial + periodic fetch
    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.list_allowlist(Empty {}).await {
                set_allowlist.set(resp.into_inner().domains);
            }
            if let Ok(resp) = client.list_denylist(Empty {}).await {
                set_denylist.set(resp.into_inner().domains);
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let add_allowlist = Callback::new(move |domain: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.add_to_allowlist(DomainRequest { domain }).await;
        });
    });

    let remove_allowlist = Callback::new(move |domain: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.remove_from_allowlist(DomainRequest { domain }).await;
        });
    });

    let add_denylist = Callback::new(move |domain: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.add_to_denylist(DomainRequest { domain }).await;
        });
    });

    let remove_denylist = Callback::new(move |domain: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.remove_from_denylist(DomainRequest { domain }).await;
        });
    });

    view! {
        <div class="grid" style="grid-template-columns:1fr 1fr">
            <DomainList
                title="Allowlist"
                items=allowlist
                on_add=add_allowlist
                on_remove=remove_allowlist
                placeholder="example.com"
            />
            <DomainList
                title="Denylist"
                items=denylist
                on_add=add_denylist
                on_remove=remove_denylist
                placeholder="ads.example.com"
            />
        </div>
    }
}
