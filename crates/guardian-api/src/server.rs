use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use tonic::transport::Server;
use tracing::info;

use crate::proto::guardian_service_server::GuardianServiceServer;
use crate::services::{guardian_service::ServiceState, GuardianServiceImpl};

/// Start the gRPC server on the given address.
pub async fn start_grpc_server(
    addr: SocketAddr,
    state: Arc<ServiceState>,
) -> Result<()> {
    let service = GuardianServiceImpl::new(state);
    let server = GuardianServiceServer::new(service);

    info!(addr = %addr, "starting gRPC server");

    Server::builder()
        .add_service(server)
        .serve(addr)
        .await?;

    Ok(())
}
