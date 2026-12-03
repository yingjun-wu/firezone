mod client_on_gateway;
mod nat_table;
mod peer_batch;

use peer_batch::{Decision, PeerBatch};

pub(crate) use crate::gateway::client_on_gateway::ClientOnGateway;

use crate::DropReason;
use crate::authorization_rejections::AuthorizationRejections;
use crate::batch::{BatchingKey, TunBatch};
use crate::gateway::client_on_gateway::{
    InboundRewrite, OutboundRewrite, ProxyIpAlreadyAssigned, TooManyDnsDomains,
    TooManyProxyIpsForDomain, TranslateOutboundResult,
};
use crate::messages::gateway::{Client, ResourceDescription};
use crate::messages::{IceCredentials, IngestToken, Key};
use crate::p2p_control::dns_resource_nat::ProxyIps;
use crate::peer_store::PeerStore;
use crate::portal_connection::PortalConnection;
use crate::unroutable_packet::UnroutablePacket;
use crate::{FailedToDecapsulate, GatewayEvent, IpConfig, p2p_control};
use anyhow::{Context, ErrorExt, Result};
use connlib_model::{ClientId, IceCandidate, PublicKey, RelayId, ResourceId, StaticSecret};
use dns_types::{DomainName, Query, Response, ResponseBuilder, ResponseCode};
use fast_random_state::FastRandomState;
use ip_packet::{FzP2pControlSlice, IpPacket};
use jiff::Timestamp;
use secrecy::ExposeSecret as _;
use snownet::{IceConfig, IceRole, Node, RelaySocket};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::iter;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const TUN_DNS_PORT: u16 = 53535;

pub struct SiteDnsQuery {
    local: SocketAddr,
    remote: SocketAddr,
    message: Query,
    transport: crate::dns::Transport,
}

impl SiteDnsQuery {
    pub fn into_parts(self) -> (SocketAddr, SocketAddr, Query, crate::dns::Transport) {
        (self.local, self.remote, self.message, self.transport)
    }
}

/// A SANS-IO implementation of a gateway's functionality.
///
/// Internally, this composes a [`snownet::Node`] with firezone's policy engine around resources.
pub struct GatewayState {
    /// Manages wireguard tunnels to clients.
    node: Node<ClientId, RelayId>,
    /// All clients we are connected to and the associated, connection-specific state.
    peers: PeerStore<ClientId, ClientOnGateway>,

    /// Tracks the flows tunneled through this Gateway.
    flow_tracker: flow_tracker::Tracker<(ClientId, ResourceId)>,
    authorization_rejections: AuthorizationRejections,

    tun_ip_config: Option<IpConfig>,

    /// Drives a 1 Hz wake-up so test harnesses (and any callers without
    /// other near-term work) pump the gateway's internal subsystems
    /// (NAT/flow tracking eviction etc.) at a regular cadence. Lazily
    /// initialised on the first `handle_timeout` call.
    next_periodic_tick: Option<Timestamp>,

    buffered_events: VecDeque<GatewayEvent>,
    buffered_transmits: VecDeque<snownet::Transmit>,

    /// Our connection to the portal, holding back ICE candidates while it is down.
    portal: PortalConnection<ClientId>,

    max_dns_domains_per_client: usize,
}

impl GatewayState {
    pub fn poll_connection_observation(
        &mut self,
    ) -> Option<snownet::ConnectionObservation<ClientId>> {
        self.node.poll_connection_observation()
    }
    pub fn dropped_connection_observations(&self) -> u64 {
        self.node.dropped_connection_observations()
    }

    pub fn new(seed: [u8; 32], now: Timestamp, anchor: clock::Anchor) -> Self {
        Self {
            peers: Default::default(),
            node: Node::new(seed, now, anchor),
            portal: Default::default(),
            buffered_events: VecDeque::default(),
            buffered_transmits: VecDeque::default(),
            flow_tracker: flow_tracker::Tracker::default(),
            authorization_rejections: Default::default(),
            tun_ip_config: None,
            next_periodic_tick: None,
            max_dns_domains_per_client: client_on_gateway::DEFAULT_MAX_DNS_DOMAINS,
        }
    }

    /// Sets how many domains of DNS resources we translate at most for each new client.
    pub fn set_max_dns_domains_per_client(&mut self, max: usize) {
        self.max_dns_domains_per_client = max;
    }

    pub fn set_flow_logs_enabled(&mut self, enabled: bool) {
        self.flow_tracker.set_enabled(enabled);
    }

    pub fn tunnel_ip_config(&self) -> Option<IpConfig> {
        self.tun_ip_config
    }

    pub fn handle_site_dns_query(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
        message: Query,
        transport: crate::dns::Transport,
    ) -> Result<SiteDnsQuery, Response> {
        let allowed = self
            .peers
            .peer_by_ip(remote.ip())
            .is_some_and(|(_, peer)| peer.allows_site_dns_query(&message));

        if !allowed {
            return Err(ResponseBuilder::for_query(&message, ResponseCode::REFUSED).build());
        }

        Ok(SiteDnsQuery {
            local,
            remote,
            message,
            transport,
        })
    }

    pub fn public_key(&self) -> sanstun::PublicKey {
        self.node.public_key()
    }

    pub fn private_key(&self) -> &StaticSecret {
        self.node.private_key()
    }

    pub fn shut_down(&mut self, now: Timestamp) {
        tracing::info!("Initiating graceful shutdown");

        self.flow_tracker.close_all(now);
        self.peers.clear();
        self.node.close_all(p2p_control::goodbye(), now);
    }

    /// Handles a packet received on the TUN device, starting a batch for its flow.
    ///
    /// `packet` is routed, translated and its flow recorded; further packets of the same flow
    /// reuse that decision through [`TunBatch::push`].
    pub fn handle_tun_input(
        &mut self,
        mut packet: IpPacket,
        now: Timestamp,
    ) -> Result<Option<TunBatch<'_, (ClientId, ResourceId)>>> {
        let flow = self.flow_tracker.begin_tun_packet(&packet, now);

        if packet.is_fz_p2p_control() {
            tracing::warn!("Packet matches heuristics of FZ p2p control protocol");
        }

        let key = BatchingKey::of(&packet);
        let dst = packet.destination();

        anyhow::ensure!(crate::is_peer(dst), UnroutablePacket::not_a_peer(&packet));

        let (cid, peer) = self
            .peers
            .peer_by_ip_mut(dst)
            .with_context(|| UnroutablePacket::no_peer_state(&packet))?;

        flow_tracker::record_peer(cid, flow_tracker::Role::Responder);

        let (key, nat) = match peer.translate_inbound(&mut packet, now) {
            Ok(InboundRewrite::None) => (key, None),
            Ok(InboundRewrite::Source(proto, ip)) => (key, Some((proto, ip))),
            Ok(InboundRewrite::IcmpError) => (None, None),
            Err(e) => return Err(e.context("Failed to translate inbound packet")),
        };

        let Some(tunnel) = encapsulate(&packet, cid, &mut self.node, now)? else {
            return Ok(None);
        };

        flow_tracker::record_transmit(tunnel.src(), tunnel.dst());

        Ok(Some(TunBatch::new(key, nat, tunnel, flow, packet)))
    }

    /// Handles UDP packets received on the network interface.
    ///
    /// Most of these packets will be WireGuard data messages and will thus yield a [`snownet::DecapsulateBatch`].
    /// Add the further segments received on the same path to it, decrypt it and pass the result to [`GatewayState::handle_peer_batch`].
    /// Some of them will however be handled internally, for example, TURN control packets exchanged with relays.
    ///
    /// In case this function returns `None`, you should call [`GatewayState::handle_timeout`] next to fully advance the internal state.
    pub fn handle_network_input(
        &mut self,
        local: SocketAddr,
        from: SocketAddr,
        packet: &[u8],
        now: Timestamp,
    ) -> Result<Option<snownet::DecapsulateBatch<'_>>> {
        match self.node.begin_decapsulate(local, from, packet, now) {
            Ok(decapsulation) => Ok(decapsulation),
            Err(e) => Err(e.context(FailedToDecapsulate(packet_kind::classify(packet)))),
        }
    }

    /// Handles the WireGuard data messages decrypted from one [`snownet::PendingDecapsulate`].
    ///
    /// `local` and `from` are the addresses the segments were received on and from. Packets of
    /// one flow reuse the routing decision of the flow's first packet in the batch.
    ///
    /// In case an item is `None`, you should call [`GatewayState::handle_timeout`] next to fully advance the internal state.
    pub fn handle_peer_batch(
        &mut self,
        decrypted: snownet::DecryptedBatch,
        local: SocketAddr,
        from: SocketAddr,
        now: Timestamp,
    ) -> Result<PeerBatch<'_>> {
        let packets = self
            .node
            .commit_decrypted(decrypted, now)
            .context(DropReason::DecapsulationFailed)
            .context(FailedToDecapsulate(packet_kind::Kind::Wireguard))?;

        Ok(PeerBatch::new(self, packets, local, from, now))
    }

    /// Handles one decrypted packet on the slow path, for when no decision of its flow is cached.
    fn handle_peer_message(
        &mut self,
        cid: ClientId,
        packet: IpPacket,
        local: SocketAddr,
        from: SocketAddr,
        now: Timestamp,
    ) -> Result<peer_batch::Outcome> {
        let key = BatchingKey::of(&packet);
        let flow = self.flow_tracker.begin_network_packet(local, from, now);

        if packet.destination().is_multicast() {
            return Ok(peer_batch::Outcome::Consumed);
        }

        flow_tracker::record_decrypted_packet(&packet);

        let Some(peer) = self.peers.peer_by_id_mut(&cid) else {
            tracing::trace!(%cid, "No peer state for connection; closing connection");
            drop(flow);
            self.cleanup_connection(&cid, now);

            return Ok(peer_batch::Outcome::Consumed);
        };

        flow_tracker::record_peer(cid, flow_tracker::Role::Responder);

        if let Some(fz_p2p_control) = packet.as_fz_p2p_control() {
            let immediate_response = match fz_p2p_control.event_type() {
                p2p_control::ASSIGNED_IPS_EVENT => {
                    handle_assigned_ips_event(fz_p2p_control, peer, &mut self.buffered_events)
                }
                p2p_control::GOODBYE_EVENT => {
                    self.peers.remove(&cid);
                    self.node.remove_connection(cid, "received `goodbye`", now);

                    return Ok(peer_batch::Outcome::Goodbye);
                }
                code => {
                    tracing::debug!(code = %code.into_u8(), "Unknown control protocol event");

                    None
                }
            };

            let Some(immediate_response) = immediate_response else {
                return Ok(peer_batch::Outcome::Consumed);
            };

            if let Some(transmit) = encrypt_packet(immediate_response, cid, &mut self.node, now)? {
                self.buffered_transmits.push_back(transmit);
            }

            return Ok(peer_batch::Outcome::Consumed);
        }

        let translated = match peer.translate_outbound(packet, now) {
            Ok(translated) => translated,
            Err(e) => return Err(e.context("Failed to translate outbound packet")),
        };

        match (translated, key) {
            (TranslateOutboundResult::Send(packet, rewrite), Some(key)) => {
                Ok(peer_batch::Outcome::Deliver(
                    packet,
                    Some(Decision {
                        key,
                        rewrite,
                        flow: flow.detach(),
                    }),
                ))
            }
            (TranslateOutboundResult::Send(packet, _), None) => {
                Ok(peer_batch::Outcome::Deliver(packet, None))
            }
            (
                TranslateOutboundResult::IcmpError {
                    reply,
                    no_authorization,
                },
                _,
            ) => {
                flow_tracker::record_icmp_error(&reply);

                if let Some(transmit) = encrypt_packet(reply, cid, &mut self.node, now)? {
                    self.buffered_transmits.push_back(transmit);
                }

                if let Some(event) = no_authorization.and_then(|rejection| {
                    self.authorization_rejections
                        .on_rejected(cid, rejection, now)
                }) && let Some(transmit) = encrypt_packet(event, cid, &mut self.node, now)?
                {
                    self.buffered_transmits.push_back(transmit);
                }

                Ok(peer_batch::Outcome::Consumed)
            }
        }
    }

    pub fn cleanup_connection(&mut self, id: &ClientId, now: Timestamp) {
        self.peers.remove(id);
        self.node.close_connection(*id, p2p_control::goodbye(), now);
    }

    /// Whether the native transport exists, including during negotiation.
    /// Resource authorizations can outlive that transport and are not sufficient
    /// to confirm that a candidate update was applied to a live connection.
    pub fn has_connection(&self, client: &ClientId) -> bool {
        self.node.has_connection(client)
    }

    pub fn add_ice_candidate(
        &mut self,
        conn_id: ClientId,
        ice_candidate: IceCandidate,
        now: Timestamp,
    ) {
        self.node
            .add_remote_candidate(conn_id, ice_candidate.into(), now);
    }

    pub fn remove_ice_candidate(
        &mut self,
        conn_id: ClientId,
        ice_candidate: IceCandidate,
        now: Timestamp,
    ) {
        self.node
            .remove_remote_candidate(conn_id, ice_candidate.into(), now);
    }

    /// Checks the connection to a Client that reconnected to the portal with a different key.
    ///
    /// Its previous state is forgotten once it authorizes with the new key.
    pub fn handle_public_key_changed(&mut self, cid: ClientId, public_key: Key, now: Timestamp) {
        self.node
            .handle_remote_key_changed(cid, public_key.into(), now);
    }

    #[tracing::instrument(level = "debug", skip_all, fields(%rid, %cid))]
    pub fn remove_access(&mut self, cid: &ClientId, rid: &ResourceId, now: Timestamp) {
        let Some(peer) = self.peers.peer_by_id_mut(cid) else {
            return;
        };

        peer.remove_resource(rid);
        if peer.is_empty() {
            self.peers.remove(cid);
            self.node
                .close_connection(*cid, p2p_control::goodbye(), now);
        }

        tracing::debug!("Access removed");
    }

    pub fn update_resource(&mut self, resource: ResourceDescription) {
        for peer in self.peers.iter_mut() {
            peer.update_resource(&resource);
        }
    }

    #[tracing::instrument(level = "debug", skip_all, fields(cid = %client.id))]
    /// `None` disables flow-log attribution for control planes without an ingest service.
    pub fn create_authorization(
        &mut self,
        client: Client,
        client_ice: IceCredentials,
        gateway_ice: IceCredentials,
        expires_at: Option<Timestamp>,
        resource: ResourceDescription,
        use_frostlink: bool,
        now: Timestamp,
        flow_logs_ingest_token: impl Into<Option<IngestToken>>,
    ) {
        let _ = self.apply_authorization(
            client,
            client_ice,
            gateway_ice,
            expires_at,
            resource,
            use_frostlink,
            now,
            flow_logs_ingest_token,
            false,
        );
    }

    /// Install the transport before the host confirms the authorization.
    pub fn try_create_authorization(
        &mut self,
        client: Client,
        client_ice: IceCredentials,
        gateway_ice: IceCredentials,
        expires_at: Option<Timestamp>,
        resource: ResourceDescription,
        use_frostlink: bool,
        now: Timestamp,
        flow_logs_ingest_token: impl Into<Option<IngestToken>>,
    ) -> Result<(), crate::AuthorizationInstallError> {
        self.apply_authorization(
            client,
            client_ice,
            gateway_ice,
            expires_at,
            resource,
            use_frostlink,
            now,
            flow_logs_ingest_token,
            true,
        )
    }

    fn apply_authorization(
        &mut self,
        client: Client,
        client_ice: IceCredentials,
        gateway_ice: IceCredentials,
        expires_at: Option<Timestamp>,
        resource: ResourceDescription,
        use_frostlink: bool,
        now: Timestamp,
        flow_logs_ingest_token: impl Into<Option<IngestToken>>,
        require_responding_relay: bool,
    ) -> Result<(), crate::AuthorizationInstallError> {
        if require_responding_relay && self.tun_ip_config.is_none() {
            return Err(crate::AuthorizationInstallError::TunNotConfigured);
        }
        let replaces_key = self
            .peers
            .peer_by_id(&client.id)
            .is_some_and(|peer| peer.public_key() != client.public_key);
        if replaces_key && !require_responding_relay {
            tracing::debug!("Client reconnected with a new key; clearing its previous state");

            self.peers.remove(&client.id);
        }

        let connection = self.node.upsert_connection_with_relay_policy(
            client.id,
            client.public_key.into(),
            sanstun::StaticSecret::from(Zeroizing::new(client.preshared_key.expose_secret().0)),
            gateway_ice.into(),
            client_ice.into(),
            IceRole::Controlled,
            IceConfig::server_default(),
            IceConfig::server_idle(),
            use_frostlink,
            now,
            require_responding_relay,
        )?;
        if require_responding_relay && connection == snownet::ConnectionUpsert::Failed {
            return Err(crate::AuthorizationInstallError::InvalidPeerKey);
        }
        if replaces_key && require_responding_relay {
            self.peers.remove(&client.id);
        }

        if connection != snownet::ConnectionUpsert::Reused {
            self.portal.forget(&client.id);
            self.buffered_events.retain(|event| match event {
                GatewayEvent::AddedIceCandidates { conn_id, .. }
                | GatewayEvent::RemovedIceCandidates { conn_id, .. } => *conn_id != client.id,
                _ => true,
            });
        }

        let result = self.allow_access(&client, flow_logs_ingest_token, expires_at, resource, now);
        if require_responding_relay {
            return result.map_err(|_| crate::AuthorizationInstallError::TunNotConfigured);
        }
        debug_assert!(result.is_ok(), "`allow_access` should never fail");
        Ok(())
    }

    /// `None` disables flow-log attribution for control planes without an ingest service.
    pub fn allow_access(
        &mut self,
        client: &Client,
        flow_logs_ingest_token: impl Into<Option<IngestToken>>,
        expires_at: Option<Timestamp>,
        resource: ResourceDescription,
        now: Timestamp,
    ) -> Result<()> {
        let gateway_tun = self.tun_ip_config.context("TUN device not configured")?;

        let expires_in = expires_at.map(|e| e.duration_since(now));

        tracing::info!(
            cid = %client.id,
            rid = %resource.id(),
            expires_in = expires_in.map(tracing::field::debug),
            "Allowing access to resource",
        );

        let peer = self.peers.upsert(client.id, || {
            let client_tun = IpConfig {
                v4: client.ipv4,
                v6: client.ipv6,
            };

            ClientOnGateway::new(
                client.id,
                client.public_key,
                client_tun,
                gateway_tun,
                self.max_dns_domains_per_client,
            )
        });

        peer.add_resource(resource.clone(), expires_at, now);
        peer.set_ingest_token(resource.id(), flow_logs_ingest_token);

        Ok(())
    }

    pub fn update_access_authorization_expiry(
        &mut self,
        client: ClientId,
        resource: ResourceId,
        new_expiry: Timestamp,
        now: Timestamp,
    ) -> Result<()> {
        let expires_in = new_expiry.duration_since(now);

        tracing::info!(
            cid = %client,
            rid = %resource,
            expires_in = ?expires_in,
            "Updating resource expiry",
        );

        self.peers
            .peer_by_id_mut(&client)
            .context("No peer state")?
            .update_resource_expiry(resource, new_expiry, now);

        Ok(())
    }

    pub fn handle_domain_resolved(
        &mut self,
        req: ResolveDnsRequest,
        resolve_result: Result<Vec<IpAddr>, Arc<anyhow::Error>>,
        now: Timestamp,
    ) -> Result<()> {
        use p2p_control::dns_resource_nat;

        let Some(client) = self.node.connection_id(req.client_public_key, now) else {
            tracing::debug!("Ignoring DNS resolution for a disconnected Client");

            return Ok(());
        };

        let result = resolve_result.and_then(|addresses| {
            let evicted = self
                .peers
                .peer_by_id_mut(&client)
                .context("Unknown peer")?
                .setup_nat(
                    req.domain.clone(),
                    req.resource,
                    BTreeSet::from_iter(addresses),
                    req.proxy_ips,
                    now,
                )?;

            Ok(evicted)
        });

        let (nat_status, evicted) = match result {
            Ok(evicted) => (dns_resource_nat::NatStatus::Active, evicted),
            Err(e)
                if e.any_is::<ProxyIpAlreadyAssigned>()
                    || e.any_is::<TooManyProxyIpsForDomain>() =>
            {
                tracing::debug!("Conflicting proxy assignment; closing connection: {e:#}");
                self.cleanup_connection(&client, now);

                return Ok(());
            }
            Err(e) if e.any_is::<TooManyDnsDomains>() => {
                tracing::debug!(domain = %req.domain, "Not setting up DNS resource NAT: {e:#}");

                (dns_resource_nat::NatStatus::Inactive, None)
            }
            Err(e) => {
                tracing::warn!("Failed to setup DNS resource NAT: {e:#}");

                (dns_resource_nat::NatStatus::Inactive, None)
            }
        };

        let evicted_statuses = evicted.into_iter().flat_map(|evicted| {
            evicted.resources.into_iter().map(move |rid| {
                (
                    rid,
                    evicted.domain.clone(),
                    dns_resource_nat::NatStatus::Evicted,
                )
            })
        });

        for (rid, domain, status) in
            iter::once((req.resource, req.domain, nat_status)).chain(evicted_statuses)
        {
            let packet = dns_resource_nat::domain_status(rid, domain, status)?;

            if let Some(transmit) = encrypt_packet(packet, client, &mut self.node, now)? {
                self.buffered_transmits.push_back(transmit);
            }
        }

        Ok(())
    }

    pub fn poll_timeout(&mut self) -> Option<Timestamp> {
        iter::empty()
            .chain(self.authorization_rejections.poll_timeout())
            .chain(self.node.poll_timeout())
            .chain(self.next_periodic_tick)
            .min()
    }

    pub fn handle_timeout(&mut self, now: Timestamp) {
        self.node.handle_timeout(now);
        self.drain_node_events();

        self.flow_tracker.handle_timeout(now);
        self.authorization_rejections.handle_timeout(now);

        let empty = self
            .peers
            .due_mut(now)
            .filter_map(|(id, peer)| {
                peer.handle_timeout(now);

                peer.is_empty().then_some(id)
            })
            .collect::<Vec<_>>();
        self.peers.reindex();

        for id in empty {
            self.peers.remove(&id);
            tracing::debug!(cid = %id, "Access to last resource for Client removed");

            self.node.close_connection(id, p2p_control::goodbye(), now);
        }

        self.next_periodic_tick = Some(now + Duration::from_secs(1));
    }

    fn drain_node_events(&mut self) {
        let mut added_ice_candidates =
            HashMap::<ClientId, BTreeSet<IceCandidate>, FastRandomState>::default();
        let mut removed_ice_candidates =
            HashMap::<ClientId, BTreeSet<IceCandidate>, FastRandomState>::default();

        while let Some(event) = self.node.poll_event() {
            match event {
                snownet::Event::ConnectionFailed(id) | snownet::Event::ConnectionClosed(id) => {
                    // We purposely don't clear the peer-state here.
                    // The Client might re-establish the connection but if it hasn't cleared its local state too,
                    // it will consider all its access authorizations to be still valid.
                    self.portal.forget(&id);
                }
                snownet::Event::NewIceCandidate {
                    connection,
                    candidate,
                } if !self.portal.is_connected() => {
                    self.portal.hold_added(connection, candidate.into());
                }
                snownet::Event::InvalidateIceCandidate {
                    connection,
                    candidate,
                } if !self.portal.is_connected() => {
                    self.portal.hold_removed(connection, candidate.into());
                }
                snownet::Event::NewIceCandidate {
                    connection,
                    candidate,
                } => {
                    added_ice_candidates
                        .entry(connection)
                        .or_default()
                        .insert(candidate.into());
                }
                snownet::Event::InvalidateIceCandidate {
                    connection,
                    candidate,
                } => {
                    removed_ice_candidates
                        .entry(connection)
                        .or_default()
                        .insert(candidate.into());
                }
                snownet::Event::ConnectionEstablished(id) => {
                    tracing::info!(client_id = %id, "Native connection established: WireGuard handshake and nominated socket ready");
                }
                snownet::Event::NoRelays { blocked } => {
                    self.buffered_events.push_back(GatewayEvent::NoRelays {
                        excluded_relay_ids: blocked,
                    });
                }
                snownet::Event::SocketTaken => {
                    self.buffered_events.push_back(GatewayEvent::SocketTaken)
                }
            }
        }

        for (conn_id, candidates) in added_ice_candidates.into_iter() {
            self.buffered_events
                .push_back(GatewayEvent::AddedIceCandidates {
                    conn_id,
                    candidates,
                })
        }

        for (conn_id, candidates) in removed_ice_candidates.into_iter() {
            self.buffered_events
                .push_back(GatewayEvent::RemovedIceCandidates {
                    conn_id,
                    candidates,
                })
        }
    }

    pub fn reset(&mut self, now: Timestamp, reason: &str) {
        tracing::info!("Resetting network state ({reason})");

        self.node.reset(now);
        self.drain_node_events();
    }

    pub fn poll_transmit(&mut self) -> Option<snownet::Transmit> {
        self.buffered_transmits
            .pop_front()
            .or_else(|| self.node.poll_transmit())
    }

    pub fn poll_event(&mut self) -> Option<GatewayEvent> {
        self.buffered_events.pop_front()
    }

    /// Records whether we currently have a live connection to the portal.
    ///
    /// While disconnected, ICE candidate changes are held back. On the disconnected ->
    /// connected edge, the held changes are flushed to their clients, one batch per
    /// connection.
    pub fn set_portal_connected(&mut self, connected: bool) {
        if !connected {
            self.portal.disconnect();
            return;
        }

        let held = self.portal.connect();

        for (conn_id, candidates) in held.added {
            if candidates.is_empty() {
                continue;
            }

            self.buffered_events
                .push_back(GatewayEvent::AddedIceCandidates {
                    conn_id,
                    candidates,
                });
        }

        for (conn_id, candidates) in held.removed {
            if candidates.is_empty() {
                continue;
            }

            self.buffered_events
                .push_back(GatewayEvent::RemovedIceCandidates {
                    conn_id,
                    candidates,
                });
        }
    }

    pub fn update_relays(
        &mut self,
        to_remove: BTreeSet<RelayId>,
        to_add: BTreeSet<(RelayId, RelaySocket, String, String, String)>,
        now: Timestamp,
    ) {
        self.node.update_relays(to_remove, &to_add, now);
        self.drain_node_events()
    }

    /// Sets the local sockets to advertise as host candidates in addition to the ones learned from relays.
    ///
    /// Sockets on IPs that route through the tunnel are rejected.
    pub fn set_additional_host_candidates(&mut self, sockets: Vec<SocketAddr>, now: Timestamp) {
        self.node
            .set_additional_host_candidates(crate::additional_host_candidates(sockets), now);
        self.drain_node_events()
    }

    pub fn update_tun_device(&mut self, config: IpConfig) {
        self.tun_ip_config = Some(config);
    }

    pub fn retain_authorizations(
        &mut self,
        mut authorizations: BTreeMap<ClientId, BTreeSet<ResourceId>>,
    ) {
        for client in self.peers.iter_mut() {
            let resources = authorizations.remove(&client.id()).unwrap_or_default();

            client.retain_authorizations(resources);
        }
    }
}

fn handle_assigned_ips_event(
    fz_p2p_control: FzP2pControlSlice,
    peer: &ClientOnGateway,
    buffered_events: &mut VecDeque<GatewayEvent>,
) -> Option<IpPacket> {
    use p2p_control::dns_resource_nat;

    let Ok(req) = dns_resource_nat::decode_assigned_ips(fz_p2p_control)
        .inspect_err(|e| tracing::debug!("{e:#}"))
    else {
        return None;
    };

    if !peer.is_allowed(req.resource) {
        tracing::warn!(cid = %peer.id(), rid = %req.resource, domain = %req.domain, "Received `AssignedIpsEvent` for resource that is not allowed");

        return inactive_domain_status(req.resource, req.domain);
    }

    let Some(proxy_ips) = req.proxy_ips else {
        tracing::debug!(cid = %peer.id(), rid = %req.resource, domain = %req.domain, "Received `AssignedIpsEvent` with invalid proxy IPs");

        return inactive_domain_status(req.resource, req.domain);
    };

    // TODO: Should we throttle concurrent events for the same domain?

    buffered_events.push_back(GatewayEvent::ResolveDns(ResolveDnsRequest {
        domain: req.domain,
        client_public_key: peer.public_key().into(),
        resource: req.resource,
        proxy_ips,
    }));

    None
}

fn inactive_domain_status(resource: ResourceId, domain: DomainName) -> Option<IpPacket> {
    p2p_control::dns_resource_nat::domain_status(
        resource,
        domain,
        p2p_control::dns_resource_nat::NatStatus::Inactive,
    )
    .inspect_err(|e| tracing::warn!("Failed to create `DomainStatus` packet: {e:#}"))
    .ok()
}

fn encrypt_packet(
    packet: IpPacket,
    cid: ClientId,
    node: &mut Node<ClientId, RelayId>,
    now: Timestamp,
) -> Result<Option<snownet::Transmit>> {
    let Some(batch) = encapsulate(&packet, cid, node, now)? else {
        return Ok(None);
    };

    Ok(Some(batch.encrypt_single(&packet)?))
}

fn encapsulate<'n>(
    packet: &IpPacket,
    cid: ClientId,
    node: &'n mut Node<ClientId, RelayId>,
    now: Timestamp,
) -> Result<Option<snownet::EncapsulateBatch<'n>>> {
    match node.encapsulate(cid, packet, now) {
        Ok(batch) => Ok(batch),
        // The Gateway does not buffer: it only sends in response to Client traffic.
        Err(e) if e.any_is::<snownet::StillConnecting>() => {
            tracing::debug!(%cid, "Connection is still establishing; dropping packet");
            Ok(None)
        }
        Err(e) if e.any_is::<snownet::UnknownConnection>() => {
            Err(e.context(UnroutablePacket::not_connected(packet)))
        }
        Err(e) => Err(e).context("Failed to encapsulate"),
    }
}

/// Opaque request struct for when a domain name needs to be resolved.
#[derive(Debug)]
pub struct ResolveDnsRequest {
    domain: DomainName,
    client_public_key: PublicKey,
    resource: ResourceId,
    proxy_ips: ProxyIps,
}

impl ResolveDnsRequest {
    pub fn domain(&self) -> &DomainName {
        &self.domain
    }

    pub fn client_public_key(&self) -> PublicKey {
        self.client_public_key
    }

    pub fn proxy_ips(&self) -> &ProxyIps {
        &self.proxy_ips
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::messages::{Key, gateway::ResourceDescriptionCidr};

    fn authorize(state: &mut GatewayState, version: u8, now: Timestamp) {
        state.create_authorization(
            Client {
                id: ClientId::from_u128(1),
                public_key: PublicKey::from([9; 32]).into(),
                preshared_key: Box::new(Key([version; 32])).into(),
                ipv4: "100.65.0.1".parse().unwrap(),
                ipv6: "fd00:2021:1111::1".parse().unwrap(),
            },
            IceCredentials {
                username: format!("client-{version}"),
                password: "password".into(),
            },
            IceCredentials {
                username: format!("gateway-{version}"),
                password: "password".into(),
            },
            None,
            ResourceDescription::Cidr(ResourceDescriptionCidr {
                id: ResourceId::from_u128(version.into()),
                address: "172.20.0.0/16".parse().unwrap(),
                name: "private".into(),
                filters: vec![],
            }),
            false,
            now,
            None,
        )
    }

    #[test]
    fn transport_presence_does_not_follow_retained_resource_authorization() {
        let now = Timestamp::UNIX_EPOCH;
        let anchor = clock::Anchor { timestamp: now, instant: std::time::Instant::now() };
        let mut state = GatewayState::new([8; 32], now, anchor);
        state.update_tun_device(IpConfig {
            v4: "100.64.0.1".parse().unwrap(),
            v6: "fd00:2021:1111::2".parse().unwrap(),
        });
        let client = ClientId::from_u128(1);
        authorize(&mut state, 1, now);
        assert!(state.has_connection(&client));
        crate::test_utils::discover_relay(&mut state.node, now);
        let now = now + Duration::from_millis(2);
        authorize(&mut state, 1, now);
        assert!(state.has_connection(&client), "negotiating connections accept candidates");
        assert!(!state.node.is_connected(&client));
        assert!(!state.has_connection(&ClientId::from_u128(2)));

        let _ = state.poll_timeout();
        let expired = now + Duration::from_secs(11);
        state.handle_timeout(expired);
        assert!(!state.has_connection(&client));
        // Resource state intentionally survives native setup failure.
        state.update_access_authorization_expiry(
            client, ResourceId::from_u128(1), expired + Duration::from_secs(60), expired,
        ).unwrap();
        assert!(!state.has_connection(&client));

        authorize(&mut state, 2, expired);
        assert!(state.has_connection(&client));
        state.remove_access(&client, &ResourceId::from_u128(1), expired);
        assert!(state.has_connection(&client));
        state.remove_access(&client, &ResourceId::from_u128(2), expired);
        assert!(!state.has_connection(&client));
    }

    #[test_case::test_case(false, false; "replacement")]
    #[test_case::test_case(true, false; "reuse")]
    #[test_case::test_case(false, true; "no_relays")]
    fn authorization_preserves_only_current_connection_candidates(reuse: bool, no_relays: bool) {
        let now = Timestamp::UNIX_EPOCH;
        let anchor = clock::Anchor { timestamp: now, instant: std::time::Instant::now() };
        let mut state = GatewayState::new([8; 32], now, anchor);
        state.update_tun_device(IpConfig {
            v4: "100.64.0.1".parse().unwrap(),
            v6: "fd00:2021:1111::2".parse().unwrap(),
        });
        crate::test_utils::discover_relay(&mut state.node, now);
        let now = now + Duration::from_millis(2);
        authorize(&mut state, 1, now);
        state.drain_node_events();
        while state.poll_event().is_some() {}
        let client = ClientId::from_u128(1);
        let other = ClientId::from_u128(2);
        for id in [client, other] {
            state
                .buffered_events
                .push_back(GatewayEvent::AddedIceCandidates {
                    conn_id: id,
                    candidates: BTreeSet::from(["queued-added".to_owned().into()]),
                });
            state
                .buffered_events
                .push_back(GatewayEvent::RemovedIceCandidates {
                    conn_id: id,
                    candidates: BTreeSet::from(["queued-removed".to_owned().into()]),
                });
        }
        state.set_portal_connected(false);
        for id in [client, other] {
            state.portal.hold_added(id, "held-added".to_owned().into());
            state
                .portal
                .hold_removed(id, "held-removed".to_owned().into());
        }
        if no_relays {
            state.node.update_relays(
                BTreeSet::from([RelayId::from_u128(1)]),
                &BTreeSet::new(),
                now,
            );
        }
        authorize(&mut state, if reuse { 1 } else { 2 }, now);
        state.set_portal_connected(true);
        let mut retained = Vec::new();
        while let Some(event) = state.poll_event() {
            if let GatewayEvent::AddedIceCandidates {
                conn_id,
                candidates,
            }
            | GatewayEvent::RemovedIceCandidates {
                conn_id,
                candidates,
            } = event
            {
                retained.extend(candidates.into_iter().map(|c| (conn_id, c)));
            }
        }
        for label in [
            "queued-added",
            "queued-removed",
            "held-added",
            "held-removed",
        ] {
            let candidate: IceCandidate = label.to_owned().into();
            assert!(retained.contains(&(other, candidate.clone())));
            assert_eq!(
                retained.contains(&(client, candidate)),
                reuse,
                "{label}"
            );
        }
        // Replacing a transport must not discard another resource on this peer.
        state
            .update_access_authorization_expiry(
                client,
                ResourceId::from_u128(1),
                now + Duration::from_secs(60),
                now,
            )
            .unwrap();
        if !reuse && !no_relays {
            state.drain_node_events();
            assert!(
                std::iter::from_fn(|| state.poll_event()).any(|event| matches!(event,
                    GatewayEvent::AddedIceCandidates { candidates, .. } if !candidates.is_empty()
                )),
                "replacement must still signal its new candidates"
            );
        }
    }
}
