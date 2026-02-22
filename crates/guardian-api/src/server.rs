use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use http::header::HeaderName;
use tonic::transport::Server;
use tonic_web::GrpcWebLayer;
use tower_http::cors::{Any, CorsLayer};
use tracing::info;

use crate::proto::guardian_service_server::GuardianServiceServer;
use crate::services::{guardian_service::ServiceState, GuardianServiceImpl};

/// Start the gRPC server on the given address.
/// Enables gRPC-Web + CORS so browser-based Leptos frontend can call the API directly.
pub async fn start_grpc_server(
    addr: SocketAddr,
    state: Arc<ServiceState>,
) -> Result<()> {
    let service = GuardianServiceImpl::new(state);
    let server = GuardianServiceServer::new(service);

    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_headers(Any)
        .allow_methods(Any)
        .expose_headers([
            HeaderName::from_static("grpc-status"),
            HeaderName::from_static("grpc-message"),
        ]);

    info!(addr = %addr, "starting gRPC server (gRPC-Web enabled)");

    Server::builder()
        .accept_http1(true)
        .layer(cors)
        .layer(GrpcWebLayer::new())
        .add_service(server)
        .serve(addr)
        .await?;

    Ok(())
}
