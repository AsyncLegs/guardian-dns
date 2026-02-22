use leptos::prelude::*;
use leptos_router::components::*;
use leptos_router::path;

use crate::pages::*;

#[component]
pub fn App() -> impl IntoView {
    view! {
        <Router>
            <div class="header">
                <h1>"Guardian DNS"</h1>
                <nav class="nav">
                    <a href="/">"Dashboard"</a>
                    <a href="/lists">"Lists"</a>
                    <a href="/regex">"Regex"</a>
                    <a href="/local-dns">"Local DNS"</a>
                    <a href="/forwarding">"Forwarding"</a>
                    <a href="/queries">"Queries"</a>
                    <a href="/analytics">"Analytics"</a>
                    <a href="/blocklist">"Blocklist"</a>
                    <a href="/config">"Config"</a>
                    <a href="/cache">"Cache"</a>
                </nav>
            </div>
            <main class="container">
                <Routes fallback=|| view! { <p>"Page not found"</p> }>
                    <Route path=path!("/") view=dashboard::DashboardPage />
                    <Route path=path!("/lists") view=lists::ListsPage />
                    <Route path=path!("/regex") view=regex::RegexPage />
                    <Route path=path!("/local-dns") view=local_dns::LocalDnsPage />
                    <Route path=path!("/forwarding") view=forwarding::ForwardingPage />
                    <Route path=path!("/queries") view=query_log::QueryLogPage />
                    <Route path=path!("/analytics") view=analytics::AnalyticsPage />
                    <Route path=path!("/blocklist") view=blocklist::BlocklistPage />
                    <Route path=path!("/config") view=config::ConfigPage />
                    <Route path=path!("/cache") view=cache::CachePage />
                </Routes>
            </main>
        </Router>
    }
}
