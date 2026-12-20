//! The mesh: the interface, the desired state from mycel, and the tick that
//! keeps the two together.
//!
//! Peers change only when a fresh desired state arrives (or comes from the
//! state file at start). mycel being down, the socket being idle or no
//! state yet never means "remove every peer": without any desired state,
//! the peers of an adopted interface stay as they are.

use std::{collections::HashMap, net::Ipv6Addr, time::SystemTime};

use base64::{Engine, engine::general_purpose::STANDARD};
use tracing::{info, warn};

use crate::{
    Key,
    device::{Device, DeviceError, PeerOp},
    endpoint::Track,
    key::KeyPair,
    proto::{Desired, DesiredState},
    reconcile::{Change, plan},
    state::StateFile,
};

/// The mesh of one interface.
pub struct Mesh<D> {
    device: D,
    key: KeyPair,
    port: u16,
    state_file: StateFile,
    /// The state as mycel sent it (what the state file holds).
    state: Option<DesiredState>,
    /// [`Self::state`] validated.
    desired: Option<Desired>,
    tracks: HashMap<Key, Track>,
}

impl<D: Device> Mesh<D> {
    /// Sets up the interface and applies the saved state, if any. Fails when
    /// the interface cannot be set up or configured (no CAP_NET_ADMIN, a
    /// link of that name that is not WireGuard, no WireGuard module); peer
    /// errors are only logged and retried by [`Self::tick`].
    pub async fn start(
        device: D,
        key: KeyPair,
        port: u16,
        state_file: StateFile,
    ) -> Result<Self, DeviceError> {
        let mut mesh = Self {
            device,
            key,
            port,
            state_file,
            state: None,
            desired: None,
            tracks: HashMap::new(),
        };
        match mesh.state_file.load() {
            Ok(Some(state)) => match state.validate(mesh.key.public()) {
                Ok(desired) => {
                    mesh.desired = Some(desired);
                    mesh.state = Some(state);
                }
                Err(err) => warn!(error = %err, "saved mesh state ignored"),
            },
            Ok(None) => info!("no saved mesh state; peers stay as they are until mycel sends some"),
            Err(err) => warn!(error = %err, "saved mesh state ignored"),
        }
        mesh.device.setup(mesh.address()).await?;
        mesh.device.configure(&mesh.key, mesh.port).await?;
        if let Err(err) = mesh.sync_peers().await {
            warn!(error = %err, "mesh peers not in place yet, retrying");
        }
        Ok(mesh)
    }

    pub fn key(&self) -> &KeyPair {
        &self.key
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The device, for tests.
    pub fn device(&mut self) -> &mut D {
        &mut self.device
    }

    /// This node's mesh address, once known.
    fn address(&self) -> Option<Ipv6Addr> {
        self.desired.as_ref().map(|desired| desired.address)
    }

    /// Applies a fresh desired state from mycel and saves it. An invalid
    /// state (bad own address) changes nothing. An empty peer list keeps the
    /// current peers (see [`Desired::peers`]) and only sets the address.
    /// Netlink errors are returned but the state stays the target: the tick
    /// retries.
    pub async fn apply(&mut self, mut state: DesiredState) -> Result<(), String> {
        let mut desired = state.validate(self.key.public())?;
        if desired.peers.is_none() {
            desired.peers = self.desired.as_ref().and_then(|old| old.peers.clone());
            state.peers = self
                .state
                .as_ref()
                .map(|old| old.peers.clone())
                .unwrap_or_default();
        }
        self.desired = Some(desired);
        let mut errors = Vec::new();
        if self.state.as_ref() != Some(&state) {
            if let Err(err) = self.state_file.save(&state) {
                errors.push(format!("cannot save the state: {err}"));
            }
            self.state = Some(state);
        }
        match self.device.setup(self.address()).await {
            Ok(()) => {
                if let Err(err) = self.sync_peers().await {
                    errors.push(err.to_string());
                }
            }
            Err(err) => errors.push(err.to_string()),
        }
        match errors.is_empty() {
            true => Ok(()),
            false => Err(errors.join("; ")),
        }
    }

    /// The periodic check: interface in shape (up, address, key, port),
    /// peers as desired, endpoint fallback. Errors are logged; the next tick
    /// tries again.
    pub async fn tick(&mut self) {
        if let Err(err) = self.device.setup(self.address()).await {
            warn!(error = %err, "mesh interface check failed");
            return;
        }
        if let Err(err) = self.sync_peers().await {
            warn!(error = %err, "mesh peer check failed");
        }
    }

    /// Reads the device, fixes key and port when someone changed them, and
    /// applies the peer steps one by one. Returns the first error after
    /// trying every step.
    async fn sync_peers(&mut self) -> Result<(), DeviceError> {
        let mut info = self.device.get().await?;
        if info.public_key != Some(*self.key.public()) || info.listen_port != self.port {
            if info.public_key.is_some() {
                warn!(
                    listen_port = info.listen_port,
                    "mesh interface had another key or port, setting ours"
                );
            }
            self.device.configure(&self.key, self.port).await?;
            info = self.device.get().await?;
        }
        let Some(peers) = self.desired.as_ref().and_then(|d| d.peers.as_ref()) else {
            return Ok(());
        };
        let steps = plan(&info.peers, peers, &mut self.tracks, SystemTime::now());
        let mut first_error = None;
        for step in steps {
            let key = STANDARD.encode(step.op.public_key());
            let pop = step.pop.as_deref().unwrap_or("");
            let address = step.address.map(|a| a.to_string()).unwrap_or_default();
            let endpoint = match &step.op {
                PeerOp::Set {
                    endpoint: Some(endpoint),
                    ..
                } => endpoint.to_string(),
                _ => String::new(),
            };
            if let Err(err) = self.device.apply(&step.op).await {
                warn!(pop, address, public_key = key, error = %err, "mesh peer change failed, retrying");
                first_error.get_or_insert(err);
                continue;
            }
            match step.change {
                Change::Added => info!(pop, address, endpoint, "mesh peer added"),
                Change::Removed => info!(address, public_key = key, "mesh peer removed"),
                Change::Updated => info!(pop, address, "mesh peer updated"),
                Change::NewEndpoints => info!(pop, address, endpoint, "mesh peer endpoint set"),
                Change::Switched(family) => info!(
                    pop,
                    address,
                    endpoint,
                    family = family.name(),
                    "mesh peer endpoint switched"
                ),
            }
            match step.track {
                Some(track) => {
                    self.tracks.insert(*step.op.public_key(), track);
                }
                None if step.change == Change::Removed => {
                    self.tracks.remove(step.op.public_key());
                }
                None => {}
            }
        }
        match first_error {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{
        net::SocketAddr,
        sync::{Arc, Mutex},
    };

    use super::*;
    use crate::{
        device::{DeviceInfo, PeerInfo},
        proto::{PeerSpec, allowed_ip},
    };

    /// What the fake kernel holds, shared with the test.
    #[derive(Debug, Default)]
    pub(crate) struct FakeState {
        pub(crate) up: bool,
        pub(crate) address: Option<Ipv6Addr>,
        pub(crate) private_key: Option<Key>,
        pub(crate) public_key: Option<Key>,
        pub(crate) port: u16,
        pub(crate) peers: Vec<PeerInfo>,
        pub(crate) ops: Vec<PeerOp>,
        /// Fail the next peer changes.
        pub(crate) fail: bool,
    }

    /// A [`Device`] in memory.
    #[derive(Clone, Default)]
    pub(crate) struct FakeDevice(pub(crate) Arc<Mutex<FakeState>>);

    impl FakeDevice {
        pub(crate) fn state(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.0.lock().unwrap()
        }
    }

    impl Device for FakeDevice {
        async fn setup(&mut self, address: Option<Ipv6Addr>) -> Result<(), DeviceError> {
            let mut state = self.state();
            state.up = true;
            if address.is_some() {
                state.address = address;
            }
            Ok(())
        }

        async fn configure(&mut self, key: &KeyPair, port: u16) -> Result<(), DeviceError> {
            let mut state = self.state();
            state.private_key = Some(*key.private());
            state.public_key = Some(*key.public());
            state.port = port;
            Ok(())
        }

        async fn get(&mut self) -> Result<DeviceInfo, DeviceError> {
            let state = self.state();
            Ok(DeviceInfo {
                public_key: state.public_key,
                listen_port: state.port,
                peers: state.peers.clone(),
            })
        }

        async fn apply(&mut self, op: &PeerOp) -> Result<(), DeviceError> {
            let mut state = self.state();
            if state.fail {
                return Err(DeviceError::Netlink {
                    what: "fake".into(),
                    errno: None,
                    message: "failing".into(),
                });
            }
            state.ops.push(op.clone());
            match op {
                PeerOp::Remove(key) => state.peers.retain(|p| &p.public_key != key),
                PeerOp::Set {
                    public_key,
                    allowed_ip: address,
                    endpoint,
                    update_only,
                    ..
                } => {
                    let index = match state.peers.iter().position(|p| &p.public_key == public_key) {
                        Some(index) => index,
                        None if *update_only => return Ok(()),
                        None => {
                            state.peers.push(PeerInfo {
                                public_key: *public_key,
                                endpoint: None,
                                allowed_ips: Vec::new(),
                                last_handshake: None,
                                tx_bytes: 0,
                                rx_bytes: 0,
                                keepalive: 0,
                                preshared_key: false,
                            });
                            state.peers.len() - 1
                        }
                    };
                    let peer = &mut state.peers[index];
                    if let Some(address) = address {
                        peer.allowed_ips = vec![allowed_ip(*address)];
                    }
                    if let Some(endpoint) = endpoint {
                        peer.endpoint = Some(*endpoint);
                    }
                }
            }
            Ok(())
        }
    }

    pub(crate) fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("anasto-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    pub(crate) fn spec(n: u8) -> PeerSpec {
        PeerSpec {
            pop: Some(format!("pop{n}")),
            address: format!("fe80::{n}:1"),
            public_key: STANDARD.encode([n; 32]),
            endpoint_v6: Some(format!("[2001:db8::{n}]:9535")),
            endpoint_v4: Some(format!("192.0.2.{n}:9535")),
        }
    }

    pub(crate) fn state(peers: &[u8]) -> DesiredState {
        DesiredState {
            address: "fe80::1:1".into(),
            peers: peers.iter().copied().map(spec).collect(),
        }
    }

    fn keys(device: &FakeDevice) -> Vec<u8> {
        device
            .state()
            .peers
            .iter()
            .map(|p| p.public_key[0])
            .collect()
    }

    #[tokio::test]
    async fn applies_persists_and_restarts() {
        let dir = temp_dir("mesh-apply");
        let device = FakeDevice::default();
        let key = KeyPair::from_private([1; 32]);
        let mut mesh = Mesh::start(device.clone(), key.clone(), 9535, StateFile::new(&dir))
            .await
            .unwrap();
        // A new interface: up, keyed, no address, no peers.
        {
            let s = device.state();
            assert!(s.up && s.address.is_none() && s.port == 9535);
            assert_eq!(s.public_key, Some(*key.public()));
        }
        // The node's own key in the peer list is skipped.
        let mut own = spec(9);
        own.public_key = key.public_base64();
        let mut desired = state(&[2, 3]);
        desired.peers.push(own);
        mesh.apply(desired).await.unwrap();
        assert_eq!(keys(&device), [2, 3]);
        assert_eq!(device.state().address, Some("fe80::1:1".parse().unwrap()));
        let endpoint: SocketAddr = "[2001:db8::2]:9535".parse().unwrap();
        assert_eq!(device.state().peers[0].endpoint, Some(endpoint));
        // Ticks change nothing.
        let ops = device.state().ops.len();
        mesh.tick().await;
        mesh.tick().await;
        assert_eq!(device.state().ops.len(), ops);
        // A fresh list without peer 2 removes it.
        mesh.apply(state(&[3])).await.unwrap();
        assert_eq!(keys(&device), [3]);
        // A list of only ourselves and an invalid entry keeps the peers.
        let mut only_us = spec(9);
        only_us.public_key = key.public_base64();
        let mut invalid = spec(4);
        invalid.address = "2001:db8::4".into();
        let mut nothing = state(&[]);
        nothing.peers = vec![only_us, invalid];
        mesh.apply(nothing).await.unwrap();
        assert_eq!(keys(&device), [3]);
        // An empty list keeps the peers but takes the address.
        let mut moved = state(&[]);
        moved.address = "fe80::1:2".into();
        mesh.apply(moved).await.unwrap();
        assert_eq!(keys(&device), [3]);
        assert_eq!(device.state().address, Some("fe80::1:2".parse().unwrap()));
        // The saved state has the address and the kept peers.
        let saved = StateFile::new(&dir).load().unwrap().unwrap();
        assert_eq!(saved.address, "fe80::1:2");
        assert_eq!(saved.peers, [spec(3)]);
        // A bad request changes nothing.
        let mut bad = state(&[4]);
        bad.address = "2001:db8::1".into();
        assert!(mesh.apply(bad).await.is_err());
        assert_eq!(keys(&device), [3]);
        assert_eq!(StateFile::new(&dir).load().unwrap().unwrap(), saved);

        // Restart on a fresh "kernel" (reboot): the saved state comes back.
        let rebooted = FakeDevice::default();
        Mesh::start(rebooted.clone(), key.clone(), 9535, StateFile::new(&dir))
            .await
            .unwrap();
        assert_eq!(keys(&rebooted), [3]);
        assert_eq!(rebooted.state().address, Some("fe80::1:2".parse().unwrap()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn without_state_leaves_peers_alone() {
        let dir = temp_dir("mesh-nostate");
        let device = FakeDevice::default();
        // An adopted interface with a peer someone else added.
        device.state().peers.push(PeerInfo {
            public_key: [7; 32],
            endpoint: None,
            allowed_ips: vec![],
            last_handshake: None,
            tx_bytes: 0,
            rx_bytes: 0,
            keepalive: 25,
            preshared_key: false,
        });
        let key = KeyPair::from_private([1; 32]);
        let mut mesh = Mesh::start(device.clone(), key, 9535, StateFile::new(&dir))
            .await
            .unwrap();
        mesh.tick().await;
        assert_eq!(keys(&device), [7]);
        // An empty list (mycel without peers yet) does not remove it either.
        mesh.apply(state(&[])).await.unwrap();
        mesh.tick().await;
        assert_eq!(keys(&device), [7]);
        assert!(device.state().ops.is_empty());
        // The first real list does.
        mesh.apply(state(&[2])).await.unwrap();
        assert_eq!(keys(&device), [2]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn retries_failed_changes_and_fixes_the_key() {
        let dir = temp_dir("mesh-retry");
        let device = FakeDevice::default();
        let key = KeyPair::from_private([1; 32]);
        let mut mesh = Mesh::start(device.clone(), key.clone(), 9535, StateFile::new(&dir))
            .await
            .unwrap();
        device.state().fail = true;
        assert!(mesh.apply(state(&[2])).await.is_err());
        assert!(keys(&device).is_empty());
        // Saved anyway: it is the target.
        assert!(StateFile::new(&dir).load().unwrap().is_some());
        device.state().fail = false;
        mesh.tick().await;
        assert_eq!(keys(&device), [2]);
        // Someone changed the port: set back.
        device.state().port = 51820;
        mesh.tick().await;
        assert_eq!(device.state().port, 9535);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
