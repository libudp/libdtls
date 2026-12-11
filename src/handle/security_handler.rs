/*
 * Copyright 2026 Ada Morgan, John Regan and the libudp-dtls contributors
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

use crate::SecurityManager;
use crate::events::{
    SecurityInactiveEvent, SecurityInvalidEvent, SecurityReadyEvent, SecurityShutdownEvent,
};
use bytes::BytesMut;
use dimpl::{Config, Dtls, DtlsCertificate, Output};
use libudp::Message;
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::hooks::{EventListener, ListenerAdapter};
use libudp::utils::concurrent::enqueue;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls_platform_verifier::Verifier;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

/// Handler that encrypts a channel with DTLS 1.2 or 1.3, with one session for each remote address.
///
/// Add it with [`add_event_listener_provider`](libudp::DefaultSocketManagerBuilder::add_event_listener_provider)
/// before the listeners of the application, so it sits next to the socket and every channel gets its own sessions.
/// A connected socket is the client: it starts the handshake with its
/// [`remote_address`](DatagramChannel::remote_address), and the next listeners get
/// [`on_ready`](ListenerAdapter::on_ready) once the handshake is complete, with a [`SecurityReadyEvent`] right before
/// it. A socket that is not connected is the server: the next listeners get [`on_ready`](ListenerAdapter::on_ready)
/// right away, every new remote address starts a session, and a [`SecurityReadyEvent`] tells when its handshake is
/// complete. If a handshake fails they get a [`SecurityInvalidEvent`] instead.
///
/// The next listeners read and write plaintext messages, each one a single record. Messages written to a remote
/// address before its handshake is complete are kept and sent after it.
///
/// When a next listener closes the channel, a `close_notify` alert is sent to every remote address before it. A
/// `close_notify` alert from a remote address fires a [`SecurityInactiveEvent`], and the end of a session without it
/// fires a [`SecurityShutdownEvent`], unless this side closed the channel first. On a connected socket both close the
/// channel.
///
/// The client verifies the certificate of the server with the
/// [`issuer_manager`](SecurityManager::issuer_manager) against the [`endpoint`](SecurityHandler::set_endpoint), and
/// the server verifies the certificates of the clients with the
/// [`accept_issuer_manager`](SecurityManager::accept_issuer_manager), if one is set. Only the leaf certificate is
/// verified, because the engine does not keep the rest of the chain. A certificate that fails fires a
/// [`SecurityInvalidEvent`] without an alert to the remote address.
#[derive(Debug)]
pub struct SecurityHandler {
    config: Arc<Config>,
    certificate: DtlsCertificate,
    manager: Arc<SecurityManager>,
    endpoint: Option<ServerName<'static>>,
    mapping: Arc<Mutex<Mapping>>,
    closed: bool,
}

#[derive(Debug, Default)]
struct Mapping {
    sessions: HashMap<SocketAddr, Session>,
    timeout: Option<Instant>,
}

#[derive(Debug)]
struct Session {
    engine: Dtls,
    issuer_manager: Option<IssuerManager>,
    verified: bool,
    ready: bool,
    queue: VecDeque<BytesMut>,
    timeout: Instant,
}

#[derive(Debug)]
enum IssuerManager {
    Connect(Arc<dyn ServerCertVerifier>, ServerName<'static>),
    Accept(Arc<dyn ClientCertVerifier>),
}

impl SecurityHandler {
    /// Creates a new handler with the specified engine configuration and certificate, with the settings of the
    /// specified [`SecurityManager`].
    pub fn new(
        config: Arc<Config>,
        certificate: DtlsCertificate,
        manager: Arc<SecurityManager>,
    ) -> Self {
        Self {
            config,
            certificate,
            manager,
            endpoint: None,
            mapping: Arc::default(),
            closed: false,
        }
    }

    /// Sets the name of the server that its certificate is verified against, on a connected socket.
    ///
    /// Default: the IP address of the [`remote_address`](DatagramChannel::remote_address)
    pub fn set_endpoint(mut self, endpoint: ServerName<'static>) -> Self {
        self.endpoint = Some(endpoint);
        self
    }

    /// The [`SecurityManager`] with the settings of this handler.
    pub fn security_manager(&self) -> &SecurityManager {
        &self.manager
    }

    fn start_handshake(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
    ) -> io::Result<()> {
        let mut engine = self.engine();
        engine.set_active(true);
        let endpoint = self
            .endpoint
            .clone()
            .unwrap_or_else(|| ServerName::from(address.ip()));
        let manager = match &self.manager.issuer_manager {
            Some(manager) => Ok(Arc::clone(manager)),
            None => Verifier::new(Arc::new(aws_lc_rs::default_provider()))
                .map(|verifier| Arc::new(verifier) as Arc<dyn ServerCertVerifier>),
        };
        let (manager, result) = match manager {
            Ok(manager) => (
                Some(IssuerManager::Connect(manager, endpoint)),
                engine.handle_timeout(Instant::now()).map_err(invalid),
            ),
            Err(error) => (None, Err(io::Error::new(io::ErrorKind::InvalidData, error))),
        };
        let timeout = {
            let mut mapping = lock(&self.mapping);
            mapping
                .sessions
                .insert(address, Session::new(engine, manager));
            mapping.execute(channel, address, result)
        };
        schedule(&self.mapping, &self.config, channel, timeout);
        Ok(())
    }

    fn engine(&self) -> Dtls {
        Dtls::new_auto(
            Arc::clone(&self.config),
            self.certificate.clone(),
            Instant::now(),
        )
    }
}

impl Mapping {
    fn unwrap(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        message: Message,
    ) -> Option<Instant> {
        let address = message.address();
        let engine = &mut self.sessions.get_mut(&address)?.engine;
        let result = engine
            .handle_timeout(Instant::now())
            .and_then(|()| engine.handle_packet(message.data()))
            .map_err(invalid);
        self.execute(channel, address, result)
    }

    fn execute(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
        result: io::Result<()>,
    ) -> Option<Instant> {
        let session = self.sessions.get_mut(&address)?;
        match result.and_then(|()| flush(session, channel, address)) {
            Ok(false) => return Some(session.timeout),
            Ok(true) => {
                channel.on_generic_event(Box::new(SecurityInactiveEvent::new(address)));
            }
            Err(error) if session.ready => {
                let event = SecurityShutdownEvent::new(address, error);
                channel.on_generic_event(Box::new(event));
            }
            Err(error) => {
                let event = SecurityInvalidEvent::new(address, error);
                channel.on_generic_event(Box::new(event));
            }
        }
        self.sessions.remove(&address);
        if channel.remote_address().is_some() {
            channel.close();
        }
        None
    }
}

impl Session {
    fn new(engine: Dtls, issuer_manager: Option<IssuerManager>) -> Self {
        Self {
            engine,
            issuer_manager,
            verified: false,
            ready: false,
            queue: VecDeque::new(),
            timeout: Instant::now(),
        }
    }
}

impl IssuerManager {
    fn verify(&self, certificate: &[u8]) -> io::Result<()> {
        let certificate = CertificateDer::from(certificate);
        let now = UnixTime::now();
        let result = match self {
            Self::Connect(manager, endpoint) => manager
                .verify_server_cert(&certificate, &[], endpoint, &[], now)
                .map(drop),
            Self::Accept(manager) => manager.verify_client_cert(&certificate, &[], now).map(drop),
        };
        result.map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
    }

    fn is_mandatory(&self) -> bool {
        match self {
            Self::Connect(..) => true,
            Self::Accept(manager) => manager.client_auth_mandatory(),
        }
    }
}

impl EventListener<Message, Message> for SecurityHandler {}

impl ListenerAdapter<Message, Message> for SecurityHandler {
    async fn on_ready(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
    ) -> io::Result<()> {
        match channel.remote_address() {
            Some(address) => self.start_handshake(channel, address),
            None => {
                channel.on_ready();
                Ok(())
            }
        }
    }

    async fn on_message_received(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        message: Message,
    ) -> io::Result<()> {
        let timeout = {
            let mut mapping = lock(&self.mapping);
            if !mapping.sessions.contains_key(&message.address()) {
                let limit = self.manager.session_limit;
                if self.closed
                    || channel.remote_address().is_some()
                    || (limit != 0 && mapping.sessions.len() >= limit)
                {
                    return Ok(());
                }
                let manager = self.manager.accept_issuer_manager.clone();
                let session = Session::new(self.engine(), manager.map(IssuerManager::Accept));
                mapping.sessions.insert(message.address(), session);
            }
            mapping.unwrap(channel, message)
        };
        schedule(&self.mapping, &self.config, channel, timeout);
        Ok(())
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
    ) -> io::Result<()> {
        let sessions = mem::take(&mut lock(&self.mapping).sessions);
        for (address, session) in sessions {
            if !session.ready {
                let error = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "disconnected during handshake",
                );
                channel.on_generic_event(Box::new(SecurityInvalidEvent::new(address, error)));
            } else if !self.closed {
                let error = io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "disconnected without close_notify",
                );
                channel.on_generic_event(Box::new(SecurityShutdownEvent::new(address, error)));
            }
        }
        channel.on_channel_disconnect();
        Ok(())
    }

    async fn write(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        message: Message,
    ) -> io::Result<()> {
        let address = message.address();
        let timeout = {
            let mut mapping = lock(&self.mapping);
            let Some(session) = mapping.sessions.get_mut(&address) else {
                return Err(io::ErrorKind::NotConnected.into());
            };
            if !session.ready {
                session.queue.push_back(message.into_data());
                return Ok(());
            }
            let engine = &mut session.engine;
            let result = engine
                .handle_timeout(Instant::now())
                .and_then(|()| engine.send_application_data(message.data()))
                .map(drop)
                .map_err(invalid);
            mapping.execute(channel, address, result)
        };
        schedule(&self.mapping, &self.config, channel, timeout);
        Ok(())
    }

    async fn close(&mut self, channel: &mut DatagramChannel<Message, Message>) -> io::Result<()> {
        self.closed = true;
        {
            let mut mapping = lock(&self.mapping);
            let addresses: Vec<SocketAddr> = mapping.sessions.keys().copied().collect();
            for address in addresses {
                if let Some(session) = mapping.sessions.get_mut(&address) {
                    let engine = &mut session.engine;
                    let result = engine
                        .handle_timeout(Instant::now())
                        .and_then(|()| engine.close())
                        .map_err(invalid);
                    mapping.execute(channel, address, result);
                }
            }
        }
        channel.close();
        Ok(())
    }
}

fn flush(
    session: &mut Session,
    channel: &mut DatagramChannel<Message, Message>,
    address: SocketAddr,
) -> io::Result<bool> {
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let mut written = false;
    let mut closed = false;
    session.timeout = loop {
        match session.engine.poll_output(&mut buffer) {
            Output::Packet(packet) => {
                channel
                    .write(Message::new(BytesMut::from(packet), address))
                    .ok();
                written = true;
            }
            Output::BufferTooSmall { needed } => buffer.resize(needed, 0),
            Output::Timeout(timeout) => break timeout,
            Output::PeerCert(certificate) => {
                if let Some(manager) = &session.issuer_manager {
                    manager.verify(certificate)?;
                    session.verified = true;
                }
            }
            Output::Connected => set_handshake_success(session, channel, address)?,
            Output::ApplicationData(data) => {
                channel.on_message_received(Message::new(BytesMut::from(data), address));
            }
            Output::CloseNotify => closed = true,
            _ => {}
        }
    };
    if written {
        channel.flush();
    }
    Ok(closed)
}

fn set_handshake_success(
    session: &mut Session,
    channel: &mut DatagramChannel<Message, Message>,
    address: SocketAddr,
) -> io::Result<()> {
    if session.ready {
        return Ok(());
    }
    if !session.verified
        && session
            .issuer_manager
            .as_ref()
            .is_some_and(IssuerManager::is_mandatory)
    {
        let error = rustls::Error::NoCertificatesPresented;
        return Err(io::Error::new(io::ErrorKind::InvalidData, error));
    }
    session.ready = true;
    let protocol = session
        .engine
        .protocol_version()
        .expect("protocol is negotiated by the handshake");
    channel.on_generic_event(Box::new(SecurityReadyEvent::new(address, protocol)));
    if channel.remote_address().is_some() {
        channel.on_ready();
    }
    for data in mem::take(&mut session.queue) {
        session
            .engine
            .send_application_data(&data)
            .map_err(invalid)?;
    }
    Ok(())
}

fn schedule(
    mapping: &Arc<Mutex<Mapping>>,
    config: &Arc<Config>,
    channel: &DatagramChannel<Message, Message>,
    timeout: Option<Instant>,
) {
    let Some(timeout) = timeout else {
        return;
    };
    let delay = timeout.saturating_duration_since(Instant::now());
    {
        let mut mapping = lock(mapping);
        if delay > config.handshake_timeout() || mapping.timeout.is_some_and(|next| next <= timeout)
        {
            return;
        }
        mapping.timeout = Some(timeout);
    }
    let Ok(delay) = channel
        .socket_manager()
        .socket_pool()
        .provide()
        .delay(delay)
    else {
        lock(mapping).timeout = None;
        return;
    };
    let (mapping, config, mut channel) = (Arc::clone(mapping), Arc::clone(config), channel.clone());
    let task = async move {
        delay.await;
        let next = {
            let mut guard = lock(&mapping);
            if guard.timeout != Some(timeout) {
                return;
            }
            guard.timeout = None;
            let now = Instant::now();
            let addresses: Vec<SocketAddr> = guard
                .sessions
                .iter()
                .filter(|(_, session)| session.timeout <= now)
                .map(|(address, _)| *address)
                .collect();
            for address in addresses {
                if let Some(session) = guard.sessions.get_mut(&address) {
                    let result = session.engine.handle_timeout(now).map_err(invalid);
                    guard.execute(&mut channel, address, result);
                }
            }
            guard.sessions.values().map(|session| session.timeout).min()
        };
        schedule(&mapping, &config, &channel, next);
        channel.thread_channel().flush().ok();
    };
    enqueue(task).ok();
}

fn lock(mapping: &Mutex<Mapping>) -> MutexGuard<'_, Mapping> {
    mapping.lock().unwrap_or_else(PoisonError::into_inner)
}

fn invalid(error: dimpl::Error) -> io::Error {
    match error {
        dimpl::Error::Timeout(_) => io::Error::new(io::ErrorKind::TimedOut, error),
        _ => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DefaultSecurityManagerBuilder;
    use libudp::events::GenericEvent;
    use libudp::{DefaultSocketManagerBuilder, SocketManager};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::server::WebPkiClientVerifier;
    use std::net::UdpSocket;
    use std::sync::mpsc::{self, Sender};
    use std::time::Duration;

    const TIMEOUT: Duration = Duration::from_secs(5);

    struct TestHandler {
        callback: Sender<String>,
        payload: Vec<u8>,
    }

    impl EventListener<Message, Message> for TestHandler {
        async fn on_generic_event(
            &mut self,
            _channel: &mut DatagramChannel<Message, Message>,
            event: Box<dyn GenericEvent>,
        ) -> io::Result<()> {
            self.callback.send(label(event)).ok();
            Ok(())
        }
    }

    impl ListenerAdapter<Message, Message> for TestHandler {
        async fn on_ready(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
        ) -> io::Result<()> {
            if let (false, Some(address)) = (self.payload.is_empty(), channel.remote_address()) {
                let message = Message::new(BytesMut::from(&self.payload[..]), address);
                channel.send_message(message).await?;
            }
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            if self.payload.is_empty() {
                let address = message.address();
                return channel
                    .send_message(Message::new(message.into_data(), address))
                    .await;
            }
            let result = if message.data()[..] == self.payload[..] {
                "echo"
            } else {
                "mismatch"
            };
            self.callback.send(result.to_owned()).ok();
            channel.close();
            Ok(())
        }

        async fn write(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            channel.write(message)
        }
    }

    fn label(mut event: Box<dyn GenericEvent>) -> String {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            format!("ready {:?}", event.protocol())
        } else if event.is::<SecurityInactiveEvent>() {
            "inactive".to_owned()
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            format!("invalid {:?}", event.error().kind())
        } else if let Some(event) = event.downcast_mut::<SecurityShutdownEvent>() {
            format!("shutdown {:?}", event.error().kind())
        } else {
            String::new()
        }
    }

    fn issuer() -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    fn certificate(issuer: &CertifiedIssuer<'static, KeyPair>) -> DtlsCertificate {
        let key = KeyPair::generate().unwrap();
        let certificate = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, issuer)
            .unwrap();
        DtlsCertificate {
            certificate: certificate.der().to_vec(),
            private_key: key.serialize_der(),
        }
    }

    fn roots(issuer: &CertifiedIssuer<'static, KeyPair>) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots.add(issuer.der().clone()).unwrap();
        Arc::new(roots)
    }

    fn accept_issuer_manager(
        issuer: &CertifiedIssuer<'static, KeyPair>,
    ) -> Arc<dyn ClientCertVerifier> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        WebPkiClientVerifier::builder_with_provider(roots(issuer), provider)
            .build()
            .unwrap()
    }

    fn socket_accept_manager(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        security: DefaultSecurityManagerBuilder,
        callback: Sender<String>,
    ) -> (SocketManager, SocketAddr) {
        let config = Arc::new(Config::default());
        let certificate = certificate(issuer);
        let security = security.build();
        let manager = DefaultSocketManagerBuilder::new()
            .set_local_address("127.0.0.1:0".parse().unwrap())
            .add_event_listener_provider(move || {
                SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                )
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: Vec::new(),
            })
            .build()
            .unwrap();
        let address = manager.local_address();
        (manager, address)
    }

    fn socket_connect_manager(
        config: Config,
        issuer: &CertifiedIssuer<'static, KeyPair>,
        address: SocketAddr,
        payload: Vec<u8>,
        callback: Sender<String>,
    ) -> SocketManager {
        let config = Arc::new(config);
        let certificate = certificate(issuer);
        let provider = Arc::new(aws_lc_rs::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(roots(issuer), provider)
            .build()
            .unwrap();
        let security = DefaultSecurityManagerBuilder::new()
            .set_issuer_manager(verifier)
            .build();
        DefaultSocketManagerBuilder::new()
            .set_local_address("127.0.0.1:0".parse().unwrap())
            .set_remote_address(address)
            .add_event_listener_provider(move || {
                SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                )
                .set_endpoint(ServerName::try_from("localhost").unwrap())
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: payload.clone(),
            })
            .build()
            .unwrap()
    }

    fn handshake_config() -> Config {
        Config::builder()
            .handshake_timeout(Duration::from_millis(500))
            .build()
            .unwrap()
    }

    #[test]
    fn echo() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let (sender, client_events) = mpsc::channel();
        let payload = b"ping".to_vec();
        let _client = socket_connect_manager(Config::default(), &issuer, address, payload, sender);

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(server_events.recv_timeout(TIMEOUT).unwrap(), "inactive");
        assert!(
            !client_events
                .recv_timeout(Duration::from_millis(500))
                .is_ok_and(|event| event.starts_with("shutdown"))
        );
    }

    #[test]
    fn echo_large() {
        let issuer = issuer();
        let (sender, _server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let payload = (0..1100).map(|index| (index % 251) as u8).collect();
        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(Config::default(), &issuer, address, payload, sender);

        assert!(
            client_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
    }

    #[test]
    fn handshake_timeout() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let (sender, client_events) = mpsc::channel();
        let config = handshake_config();
        let _client = socket_connect_manager(config, &issuer(), address, Vec::new(), sender);

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid TimedOut"
        );
    }

    #[test]
    fn session_limit() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new().set_session_limit(1);
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let (sender, first_events) = mpsc::channel();
        let _first =
            socket_connect_manager(Config::default(), &issuer, address, Vec::new(), sender);
        assert!(
            first_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );

        let (sender, second_events) = mpsc::channel();
        let config = handshake_config();
        let _second = socket_connect_manager(config, &issuer, address, Vec::new(), sender);

        assert_eq!(
            second_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid TimedOut"
        );
        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );
        assert!(server_events.try_recv().is_err());
    }

    #[test]
    fn unknown_issuer() {
        let (sender, _server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer(), security, sender);
        let (sender, client_events) = mpsc::channel();
        let config = Config::default();
        let _client = socket_connect_manager(config, &issuer(), address, Vec::new(), sender);

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid InvalidData"
        );
    }

    #[test]
    fn accept_issuer() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new()
            .set_accept_issuer_manager(accept_issuer_manager(&issuer));
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let (sender, _client_events) = mpsc::channel();
        let config = Config::default();
        let _client = socket_connect_manager(config, &issuer, address, Vec::new(), sender);

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
    }

    #[test]
    fn unknown_accept_issuer() {
        let manager = accept_issuer_manager(&issuer());
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new().set_accept_issuer_manager(manager);
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let (sender, _client_events) = mpsc::channel();
        let config = Config::default();
        let _client = socket_connect_manager(config, &issuer, address, Vec::new(), sender);

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid InvalidData"
        );
    }
}
