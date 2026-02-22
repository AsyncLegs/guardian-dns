mod app;
mod grpc;
mod proto;
mod components;
mod pages;

fn main() {
    leptos::mount::mount_to_body(app::App);
}
