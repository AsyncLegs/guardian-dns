pub mod server;
pub mod services;

pub mod proto {
    tonic::include_proto!("guardian");
}

pub use server::start_grpc_server;
