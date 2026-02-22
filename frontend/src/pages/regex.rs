use leptos::prelude::*;
use leptos::task::spawn_local;
use crate::grpc::create_client;
use crate::proto::{Empty, PatternRequest};
use crate::components::domain_list::DomainList;

#[component]
pub fn RegexPage() -> impl IntoView {
    let (deny_patterns, set_deny) = signal(Vec::<String>::new());
    let (allow_patterns, set_allow) = signal(Vec::<String>::new());

    spawn_local(async move {
        loop {
            let mut client = create_client();
            if let Ok(resp) = client.list_deny_regex(Empty {}).await {
                set_deny.set(resp.into_inner().patterns);
            }
            if let Ok(resp) = client.list_allow_regex(Empty {}).await {
                set_allow.set(resp.into_inner().patterns);
            }
            gloo_timers::future::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    let add_deny = Callback::new(move |pattern: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.add_deny_regex(PatternRequest { pattern }).await;
        });
    });

    let remove_deny = Callback::new(move |pattern: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.remove_deny_regex(PatternRequest { pattern }).await;
        });
    });

    let add_allow = Callback::new(move |pattern: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.add_allow_regex(PatternRequest { pattern }).await;
        });
    });

    let remove_allow = Callback::new(move |pattern: String| {
        spawn_local(async move {
            let mut client = create_client();
            let _ = client.remove_allow_regex(PatternRequest { pattern }).await;
        });
    });

    view! {
        <div class="grid" style="grid-template-columns:1fr 1fr">
            <DomainList
                title="Deny Regex"
                items=deny_patterns
                on_add=add_deny
                on_remove=remove_deny
                placeholder=".*tracking.*"
            />
            <DomainList
                title="Allow Regex"
                items=allow_patterns
                on_add=add_allow
                on_remove=remove_allow
                placeholder=".*safe\\.example\\.com"
            />
        </div>
    }
}
