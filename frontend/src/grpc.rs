use tonic_web_wasm_client::Client;
use crate::proto::guardian_service_client::GuardianServiceClient;

/// Create a gRPC-Web client pointing at the API server.
/// The URL is derived from the current browser location (same host, port 50051).
pub fn create_client() -> GuardianServiceClient<Client> {
    let base_url = grpc_base_url();
    let wasm_client = Client::new(base_url);
    GuardianServiceClient::new(wasm_client)
}

fn grpc_base_url() -> String {
    let window = web_sys::window().expect("no global window");
    let location = window.location();
    let hostname = location.hostname().unwrap_or_else(|_| "localhost".into());
    let protocol = location.protocol().unwrap_or_else(|_| "http:".into());
    format!("{}//{}:50051", protocol, hostname)
}
