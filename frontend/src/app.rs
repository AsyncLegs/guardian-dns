use leptos::prelude::*;
use leptos_router::components::*;
use leptos_router::path;

use crate::components::theme_toggle::ThemeToggle;
use crate::components::toast::{provide_toast_context, ToastContainer};
use crate::pages::*;

#[component]
pub fn App() -> impl IntoView {
    provide_toast_context();

    view! {
        <Router>
            <ToastContainer />
            <div class="header">
                <h1>"Guardian DNS"</h1>
                <nav class="nav">
                    <A href="/">"Dashboard"</A>
                    <A href="/lists">"Lists"</A>
                    <A href="/regex">"Regex"</A>
                    <A href="/local-dns">"Local DNS"</A>
                    <A href="/forwarding">"Forwarding"</A>
                    <A href="/queries">"Queries"</A>
                    <A href="/analytics">"Analytics"</A>
                    <A href="/blocklist">"Blocklist"</A>
                    <A href="/config">"Config"</A>
                    <A href="/cache">"Cache"</A>
                </nav>
                <ThemeToggle />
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
