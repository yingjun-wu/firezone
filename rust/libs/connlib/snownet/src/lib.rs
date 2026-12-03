//! A SANS-IO connectivity library for wireguard connections formed by ICE.

#![cfg_attr(test, allow(clippy::unwrap_in_result))]
#![cfg_attr(test, allow(clippy::unwrap_used))]

mod connection_observation;
pub use connection_observation::{ConnectionObservation, ConnectionStage};

mod agent;
mod candidate;
mod crypto;
mod node;

pub use crypto::{
    CommittedBatch, DecapsulateBatch, DecryptedBatch, EncapsulateBatch, PendingDecapsulate,
    PendingEncapsulate,
};
pub use node::{
    ConnectionPath, ConnectionUpsert, Credentials, Event, IceConfig, IceRole, NoTurnServers, Node, RoutingLoop,
    StillConnecting, Transmit, UnknownConnection,
};
pub use relay_client_proto::RelaySocket;

#[cfg(test)]
fn test_anchor() -> clock::Anchor {
    clock::Anchor {
        timestamp: jiff::Timestamp::UNIX_EPOCH,
        instant: std::time::Instant::now(),
    }
}
