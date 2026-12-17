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
use crate::entities::Connection;
use crate::events::{SecurityDisconnectEvent, SecurityInvalidEvent, SecurityShutdownEvent};
use crate::utils::SessionController;
use dimpl::{Config, Dtls, DtlsCertificate};
use libudp::Message;
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::events::GenericEvent;
use libudp::hooks::{EventListener, ListenerAdapter};
use libudp::utils::concurrent::CompletableFuture;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use rustls_platform_verifier::Verifier;
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Handler that encrypts a channel with DTLS 1.2 or 1.3, with one session for each remote address.
///
/// Add it with [`add_event_listener_provider`](libudp::DefaultSocketManagerBuilder::add_event_listener_provider)
/// before the listeners of the application, so it is next to the socket and every channel gets its own sessions.
/// A connected socket is the client: it starts the handshake with its
/// [`remote_address`](DatagramChannel::remote_address), and the next listeners get
/// [`on_ready`](ListenerAdapter::on_ready) once the handshake is complete, with a
/// [`SecurityReadyEvent`](crate::events::SecurityReadyEvent) right before it. A socket that is not connected is the
/// server: the next listeners get [`on_ready`](ListenerAdapter::on_ready) immediately, every new remote address starts
/// a session, and a [`SecurityReadyEvent`](crate::events::SecurityReadyEvent) tells when its handshake is complete. If
/// a handshake fails they get a [`SecurityInvalidEvent`] instead.
///
/// The next listeners read and write plaintext messages, each one a single record. Messages written to a remote
/// address before its handshake is complete are kept and sent after it. A message longer than the
/// [`max_message_length`](SecurityManager::max_message_length) fails with
/// [`InvalidInput`](io::ErrorKind::InvalidInput), and a message that does not fit the queue of the engine fails with
/// [`WouldBlock`](io::ErrorKind::WouldBlock). The
/// [`buffer_size`](libudp::DefaultSocketManagerBuilder::set_buffer_size) of the remote side has to fit the largest
/// datagram, otherwise the datagram is cut off and its session ends.
///
/// When a next listener closes the channel, a `close_notify` alert is sent to every remote address before it. A
/// `close_notify` alert from a remote address fires a [`SecurityInactiveEvent`](crate::events::SecurityInactiveEvent),
/// and the end of a session without it fires a [`SecurityShutdownEvent`], unless this side closed the channel first. On a connected socket both close the
/// channel. A [`SecurityDisconnectEvent`] sent by a next listener closes the session of one remote address the same
/// way, and keeps the others.
///
/// The client verifies the certificate of the server with the
/// [`issuer_manager`](SecurityManager::issuer_manager) against the [`endpoint`](SecurityHandler::set_endpoint), and
/// the server verifies the certificates of the clients with the
/// [`accept_issuer_manager`](SecurityManager::accept_issuer_manager), if one is set. Only the leaf certificate is
/// verified, because the engine does not keep the rest of the chain. A certificate that fails fires a
/// [`SecurityInvalidEvent`] without an alert to the remote address. A handler created with
/// [`create`](SecurityHandler::create) uses a pre-shared key instead, and verifies no certificate.
#[derive(Debug)]
pub struct SecurityHandler {
    config: Arc<Config>,
    certificate: Option<DtlsCertificate>,
    pub(crate) manager: Arc<SecurityManager>,
    endpoint: Option<ServerName<'static>>,
    pub(crate) controller: Arc<Mutex<SessionController>>,
    closed: bool,
}

impl SecurityHandler {
    /// Creates a new handler with the specified engine configuration and certificate, with the settings of the
    /// specified [`SecurityManager`].
    pub fn new(
        config: Arc<Config>,
        certificate: DtlsCertificate,
        manager: Arc<SecurityManager>,
    ) -> Self {
        Self::build(config, Some(certificate), manager)
    }

    /// Creates a new handler with the specified engine configuration and its pre-shared key, set with
    /// [`with_psk_client`](dimpl::ConfigBuilder::with_psk_client) or
    /// [`with_psk_server`](dimpl::ConfigBuilder::with_psk_server), with the settings of the specified
    /// [`SecurityManager`].
    ///
    /// The sessions use DTLS 1.2, the only version the engine supports with a pre-shared key. The key verifies
    /// both sides, so the [`issuer_manager`](SecurityManager::issuer_manager), the
    /// [`accept_issuer_manager`](SecurityManager::accept_issuer_manager) and the
    /// [`endpoint`](SecurityHandler::set_endpoint) are not used.
    ///
    /// # Panics
    ///
    /// If the configuration has no pre-shared key.
    pub fn create(config: Arc<Config>, manager: Arc<SecurityManager>) -> Self {
        assert!(config.psk().is_some(), "config must have a pre-shared key");
        Self::build(config, None, manager)
    }

    fn build(
        config: Arc<Config>,
        certificate: Option<DtlsCertificate>,
        manager: Arc<SecurityManager>,
    ) -> Self {
        let mut controller = SessionController::default();
        controller.afk_timeout = manager.afk_timeout;
        Self {
            config,
            certificate,
            manager,
            endpoint: None,
            controller: Arc::new(Mutex::new(controller)),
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
        let session = match self.connection(address) {
            Ok(session) => session,
            Err(error) => {
                let error = io::Error::new(io::ErrorKind::InvalidData, error);
                channel.on_generic_event(Box::new(SecurityInvalidEvent::new(address, error)));
                channel.close();
                return Ok(());
            }
        };
        let mut controller = SessionController::lock(&self.controller);
        controller.sessions.insert(address, session);
        let timeout = controller.execute(channel, address, |_| Ok(()));
        drop(controller);
        SessionController::schedule(&self.controller, &self.config, channel, timeout);
        Ok(())
    }

    fn connection(&self, address: SocketAddr) -> Result<Connection, rustls::Error> {
        if self.certificate.is_none() {
            return Ok(Connection::connect(self.engine(), None));
        }
        let manager: Arc<dyn ServerCertVerifier> = match &self.manager.issuer_manager {
            Some(manager) => Arc::clone(manager),
            None => Arc::new(Verifier::new(Arc::new(aws_lc_rs::default_provider()))?),
        };
        let endpoint = self
            .endpoint
            .clone()
            .unwrap_or_else(|| ServerName::from(address.ip()));
        Ok(Connection::connect(
            self.engine(),
            Some((manager, endpoint)),
        ))
    }

    fn engine(&self) -> Dtls {
        let config = Arc::clone(&self.config);
        match &self.certificate {
            Some(certificate) => Dtls::new_auto(config, certificate.clone(), Instant::now()),
            None => Dtls::new_12_psk(config, Instant::now()),
        }
    }
}

impl EventListener<Message, Message> for SecurityHandler {
    async fn handle_event(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        let Some(address) = event
            .downcast_mut::<SecurityDisconnectEvent>()
            .map(|event| event.remote_address())
        else {
            return channel.send_event(event);
        };
        let mut controller = SessionController::lock(&self.controller);
        controller.execute(channel, address, Dtls::close);
        controller.remove(channel, address, Ok(true));
        Ok(())
    }
}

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
        let Some(address) = message.address().as_socket() else {
            return Ok(());
        };
        let session = {
            let mut controller = SessionController::lock(&self.controller);
            if controller.callbacks.contains(&address) {
                return Ok(());
            }
            if !controller.sessions.contains_key(&address) {
                if self.closed || channel.remote_address().is_some() {
                    return Ok(());
                }
                let limit = self.manager.session_limit;
                if limit != 0 && controller.sessions.len() + controller.callbacks.len() >= limit {
                    let Some(pending) = controller.pending() else {
                        return Ok(());
                    };
                    let error = io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "session limit has been reached",
                    );
                    controller.remove(channel, pending, Err(error));
                }
                let manager = self.manager.accept_issuer_manager.clone();
                let manager = self.certificate.as_ref().and(manager);
                let session = Connection::accept(self.engine(), manager);
                controller.sessions.insert(address, session);
            }
            let Some(session) = controller.sessions.get_mut(&address) else {
                return Ok(());
            };
            session.heartbeat_start_time = Instant::now();
            if self.manager.callback_pool.is_none() || session.ready {
                let timeout = controller.execute(channel, address, |engine| {
                    handle_packet(engine, message.data())
                });
                drop(controller);
                SessionController::schedule(&self.controller, &self.config, channel, timeout);
                return Ok(());
            }
            controller.callbacks.insert(address);
            controller.sessions.remove(&address)
        };
        let (Some(pool), Some(mut session)) = (&self.manager.callback_pool, session) else {
            return Ok(());
        };
        let future = CompletableFuture::new();
        let completer = future.clone();
        let task = pool.provide().execute(move || {
            let result = session
                .engine
                .handle_timeout(Instant::now())
                .and_then(|()| handle_packet(&mut session.engine, message.data()));
            completer.complete((session, result));
        });
        if let Err(error) = task {
            SessionController::lock(&self.controller)
                .callbacks
                .remove(&address);
            channel.on_generic_event(Box::new(SecurityInvalidEvent::new(address, error)));
            if channel.remote_address().is_some() {
                channel.close();
            }
            return Ok(());
        }
        let returned = future.await;
        let mut controller = SessionController::lock(&self.controller);
        if !controller.callbacks.remove(&address) || self.closed {
            return Ok(());
        }
        let (session, result) = returned?;
        controller.sessions.insert(address, session);
        let timeout = controller.execute(channel, address, |_| result);
        drop(controller);
        SessionController::schedule(&self.controller, &self.config, channel, timeout);
        Ok(())
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
    ) -> io::Result<()> {
        let mut controller = SessionController::lock(&self.controller);
        let sessions = mem::take(&mut controller.sessions);
        let callbacks = mem::take(&mut controller.callbacks);
        drop(controller);
        let callbacks = callbacks.into_iter().map(|address| (address, false));
        let sessions = sessions
            .into_iter()
            .map(|(address, session)| (address, session.ready));
        for (address, ready) in sessions.chain(callbacks) {
            if !ready {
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
        if message.data().len() > self.manager.max_message_length {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "message is too long to be sent",
            ));
        }
        let address = message
            .address()
            .as_socket()
            .ok_or(io::ErrorKind::NotConnected)?;
        let mut controller = SessionController::lock(&self.controller);
        if controller.callbacks.contains(&address) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let Some(session) = controller.sessions.get_mut(&address) else {
            return Err(io::ErrorKind::NotConnected.into());
        };
        if !session.ready {
            session.queue.push_back(message.into_data());
            return Ok(());
        }
        let mut result = Ok(());
        let timeout = controller.execute(channel, address, |engine| {
            match engine.send_application_data(message.data()) {
                Err(dimpl::Error::TransmitQueueFull) => {
                    result = Err(io::ErrorKind::WouldBlock.into());
                    Ok(())
                }
                sent => sent.map(drop),
            }
        });
        drop(controller);
        SessionController::schedule(&self.controller, &self.config, channel, timeout);
        result
    }

    async fn close(&mut self, channel: &mut DatagramChannel<Message, Message>) -> io::Result<()> {
        self.closed = true;
        let mut controller = SessionController::lock(&self.controller);
        let addresses: Vec<SocketAddr> = controller.sessions.keys().copied().collect();
        for address in addresses {
            controller.execute(channel, address, Dtls::close);
        }
        drop(controller);
        channel.close();
        Ok(())
    }
}

fn handle_packet(engine: &mut Dtls, packet: &[u8]) -> Result<(), dimpl::Error> {
    engine.handle_packet(packet).or_else(|error| match error {
        dimpl::Error::ReceiveQueueFull => Ok(()),
        error => Err(error),
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::DefaultSecurityManagerBuilder;
    use crate::events::{SecurityInactiveEvent, SecurityReadyEvent};
    use bytes::BytesMut;
    use dimpl::CryptoError;
    use dimpl::crypto::{
        Buf, CryptoProvider, HashAlgorithm, KeyProvider, SignatureAlgorithm, SigningKey,
    };
    use dimpl::{PskResolver, SrtpProfile};
    use libudp::entities::channel::concrete::ThreadChannel;
    use libudp::events::GenericEvent;
    use libudp::requests::sockactions::SocketAction;
    use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
    use libudp::{DefaultSocketManagerBuilder, SocketManager};
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
    use rustls::RootCertStore;
    use rustls::client::WebPkiServerVerifier;
    use rustls::server::WebPkiClientVerifier;
    use rustls::server::danger::ClientCertVerifier;
    use std::net::UdpSocket;
    use std::sync::mpsc::{self, Sender};
    use std::thread::{self, ThreadId};
    use std::time::Duration;

    pub(crate) const TIMEOUT: Duration = Duration::from_secs(5);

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
                let callback = self.callback.clone();
                channel.send_message(message).queue(drop, move |error| {
                    callback.send(format!("fail {:?}", error.kind())).ok();
                })?;
            }
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            if self.payload.is_empty() {
                let address = message.address().as_socket().unwrap();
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

    pub(crate) fn issuer() -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    pub(crate) fn certificate(issuer: &CertifiedIssuer<'static, KeyPair>) -> DtlsCertificate {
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

    pub(crate) fn socket_connect_manager(
        config: Config,
        issuer: &CertifiedIssuer<'static, KeyPair>,
        security: DefaultSecurityManagerBuilder,
        address: SocketAddr,
        payload: Vec<u8>,
        callback: Sender<String>,
    ) -> SocketManager {
        let config = Arc::new(config);
        let certificate = certificate(issuer);
        let provider = Arc::new(aws_lc_rs::default_provider());
        let issuer_manager = WebPkiServerVerifier::builder_with_provider(roots(issuer), provider)
            .build()
            .unwrap();
        let security = security.set_issuer_manager(issuer_manager).build();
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
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            payload,
            sender,
        );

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
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            payload,
            sender,
        );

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
        let _client = socket_connect_manager(
            config,
            &issuer(),
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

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
        let _first = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );
        assert!(
            first_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("ready")
        );

        let (sender, second_events) = mpsc::channel();
        let config = handshake_config();
        let _second = socket_connect_manager(
            config,
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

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
    fn session_limit_pending() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new().set_session_limit(1);
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let (sender, _pending_events) = mpsc::channel();
        let _pending = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            socket.local_addr().unwrap(),
            Vec::new(),
            sender,
        );
        let mut buffer = [0; 4096];
        let (length, _) = socket.recv_from(&mut buffer).unwrap();
        socket.send_to(&buffer[..length], address).unwrap();
        socket.recv_from(&mut buffer).unwrap();

        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid ConnectionAborted"
        );
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
    }

    #[test]
    fn afk_timeout() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security =
            DefaultSecurityManagerBuilder::new().set_afk_timeout(Duration::from_millis(300));
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "shutdown TimedOut"
        );
        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "inactive");
    }

    struct DisconnectHandler;

    impl EventListener<Message, Message> for DisconnectHandler {}

    impl ListenerAdapter<Message, Message> for DisconnectHandler {
        async fn on_message_received(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            let address = message.address().as_socket().unwrap();
            if &message.data()[..] == b"leave" {
                return channel.send_event(Box::new(SecurityDisconnectEvent::new(address)));
            }
            channel
                .send_message(Message::new(message.into_data(), address))
                .await
        }

        async fn write(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            channel.write(message)
        }
    }

    #[test]
    fn disconnect() {
        let issuer = issuer();
        let config = Arc::new(Config::default());
        let certificate = certificate(&issuer);
        let security = DefaultSecurityManagerBuilder::new().build();
        let server = DefaultSocketManagerBuilder::new()
            .set_local_address("127.0.0.1:0".parse().unwrap())
            .add_event_listener_provider(move || {
                SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                )
            })
            .add_event_listener_provider(|| DisconnectHandler)
            .build()
            .unwrap();
        let address = server.local_address();
        let (sender, first_events) = mpsc::channel();
        let _first = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            b"leave".to_vec(),
            sender,
        );
        assert_eq!(first_events.recv_timeout(TIMEOUT).unwrap(), "ready DTLS1_3");
        assert_eq!(first_events.recv_timeout(TIMEOUT).unwrap(), "inactive");

        let (sender, second_events) = mpsc::channel();
        let _second = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            b"ping".to_vec(),
            sender,
        );

        assert_eq!(
            second_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(second_events.recv_timeout(TIMEOUT).unwrap(), "echo");
    }

    #[derive(Debug)]
    struct KeyResolver(Vec<u8>);

    impl PskResolver for KeyResolver {
        fn resolve(&self, _identity: &[u8]) -> Option<Vec<u8>> {
            Some(self.0.clone())
        }
    }

    fn socket_key_manager(
        address: Option<SocketAddr>,
        key: &[u8],
        payload: Vec<u8>,
        callback: Sender<String>,
    ) -> SocketManager {
        let resolver = Arc::new(KeyResolver(key.to_vec()));
        let config = match address {
            Some(_) => Config::builder().with_psk_client(b"client".to_vec(), resolver),
            None => Config::builder().with_psk_server(None, resolver),
        };
        let config = Arc::new(config.build().unwrap());
        let security = DefaultSecurityManagerBuilder::new().build();
        let mut builder =
            DefaultSocketManagerBuilder::new().set_local_address("127.0.0.1:0".parse().unwrap());
        if let Some(address) = address {
            builder = builder.set_remote_address(address);
        }
        builder
            .add_event_listener_provider(move || {
                SecurityHandler::create(Arc::clone(&config), Arc::clone(&security))
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: payload.clone(),
            })
            .build()
            .unwrap()
    }

    #[test]
    fn shared_key() {
        let (sender, server_events) = mpsc::channel();
        let server = socket_key_manager(None, b"secret", Vec::new(), sender);
        let (sender, client_events) = mpsc::channel();
        let address = Some(server.local_address());
        let _client = socket_key_manager(address, b"secret", b"ping".to_vec(), sender);

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_2"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_2"
        );
    }

    #[test]
    fn unknown_shared_key() {
        let (sender, server_events) = mpsc::channel();
        let server = socket_key_manager(None, b"secret", Vec::new(), sender);
        let (sender, _client_events) = mpsc::channel();
        let address = Some(server.local_address());
        let _client = socket_key_manager(address, b"other", b"ping".to_vec(), sender);

        assert!(
            server_events
                .recv_timeout(TIMEOUT)
                .unwrap()
                .starts_with("invalid")
        );
    }

    #[test]
    #[should_panic(expected = "config must have a pre-shared key")]
    fn create() {
        let security = DefaultSecurityManagerBuilder::new().build();
        SecurityHandler::create(Arc::new(Config::default()), security);
    }

    struct SecretHandler(Sender<(Vec<u8>, Option<SrtpProfile>)>);

    impl EventListener<Message, Message> for SecretHandler {
        async fn on_generic_event(
            &mut self,
            _channel: &mut DatagramChannel<Message, Message>,
            mut event: Box<dyn GenericEvent>,
        ) -> io::Result<()> {
            if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
                let data = event.secret_data().unwrap_or_default().to_vec();
                self.0.send((data, event.srtp_profile())).ok();
            }
            Ok(())
        }
    }

    impl ListenerAdapter<Message, Message> for SecretHandler {
        async fn on_message_received(
            &mut self,
            _channel: &mut DatagramChannel<Message, Message>,
            _message: Message,
        ) -> io::Result<()> {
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

    fn socket_secret_manager(
        issuer: &CertifiedIssuer<'static, KeyPair>,
        address: Option<SocketAddr>,
        callback: Sender<(Vec<u8>, Option<SrtpProfile>)>,
    ) -> SocketManager {
        let config = Arc::new(Config::default());
        let certificate = certificate(issuer);
        let mut security = DefaultSecurityManagerBuilder::new();
        let mut builder =
            DefaultSocketManagerBuilder::new().set_local_address("127.0.0.1:0".parse().unwrap());
        if let Some(address) = address {
            let provider = Arc::new(aws_lc_rs::default_provider());
            let issuer_manager =
                WebPkiServerVerifier::builder_with_provider(roots(issuer), provider)
                    .build()
                    .unwrap();
            security = security.set_issuer_manager(issuer_manager);
            builder = builder.set_remote_address(address);
        }
        let security = security.build();
        builder
            .add_event_listener_provider(move || {
                SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                )
                .set_endpoint(ServerName::try_from("localhost").unwrap())
            })
            .add_event_listener_provider(move || SecretHandler(callback.clone()))
            .build()
            .unwrap()
    }

    #[test]
    fn secret_data() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let server = socket_secret_manager(&issuer, None, sender);
        let (sender, client_events) = mpsc::channel();
        let _client = socket_secret_manager(&issuer, Some(server.local_address()), sender);

        let (client_data, client_profile) = client_events.recv_timeout(TIMEOUT).unwrap();
        let (server_data, server_profile) = server_events.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(client_data.len(), 88);
        assert_eq!(client_data, server_data);
        assert_eq!(client_profile, Some(SrtpProfile::AEAD_AES_256_GCM));
        assert_eq!(server_profile, client_profile);
    }

    static SIGNATURE_THREADS: Mutex<Vec<ThreadId>> = Mutex::new(Vec::new());

    #[derive(Debug)]
    struct SlowKeyProvider;

    impl KeyProvider for SlowKeyProvider {
        fn load_private_key(&self, key: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
            let key = dimpl::crypto::aws_lc_rs::default_provider()
                .key_provider
                .load_private_key(key)?;
            Ok(Box::new(SlowSigningKey(key)))
        }
    }

    #[derive(Debug)]
    struct SlowSigningKey(Box<dyn SigningKey>);

    impl SigningKey for SlowSigningKey {
        fn sign(
            &mut self,
            data: &[u8],
            hash_alg: HashAlgorithm,
            out: &mut Buf,
        ) -> Result<(), CryptoError> {
            SIGNATURE_THREADS
                .lock()
                .unwrap()
                .push(thread::current().id());
            self.0.sign(data, hash_alg, out)
        }

        fn algorithm(&self) -> SignatureAlgorithm {
            self.0.algorithm()
        }

        fn hash_algorithm(&self) -> HashAlgorithm {
            self.0.hash_algorithm()
        }

        fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
            self.0.supported_hash_algorithms()
        }
    }

    #[test]
    fn callback_pool() {
        static KEY_PROVIDER: SlowKeyProvider = SlowKeyProvider;
        let provider = CryptoProvider {
            key_provider: &KEY_PROVIDER,
            ..dimpl::crypto::aws_lc_rs::default_provider()
        };
        let config = Config::builder()
            .with_crypto_provider(provider)
            .build()
            .unwrap();
        let config = Arc::new(config);
        let issuer = issuer();
        let certificate = certificate(&issuer);

        let pool = ScheduledThreadPoolExecutor::new(1, 64).unwrap();
        let (sender, pool_threads) = mpsc::channel();
        pool.provide()
            .execute(move || {
                sender.send(thread::current().id()).ok();
            })
            .unwrap();
        let security = DefaultSecurityManagerBuilder::new()
            .set_callback_pool(pool)
            .build();
        let (sender, server_events) = mpsc::channel();
        let server = DefaultSocketManagerBuilder::new()
            .set_local_address("127.0.0.1:0".parse().unwrap())
            .add_event_listener_provider(move || {
                SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                )
            })
            .add_event_listener_provider(move || TestHandler {
                callback: sender.clone(),
                payload: Vec::new(),
            })
            .build()
            .unwrap();
        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            server.local_address(),
            b"ping".to_vec(),
            sender,
        );

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        let pool_thread = pool_threads.recv_timeout(TIMEOUT).unwrap();
        let signature_threads = SIGNATURE_THREADS.lock().unwrap();
        assert!(!signature_threads.is_empty());
        assert!(
            signature_threads
                .iter()
                .all(|thread| *thread == pool_thread)
        );
    }

    #[derive(Clone, Copy)]
    enum Failure {
        Loss,
        Duplicate,
        Delay,
    }

    fn socket_proxy(server: SocketAddr, failure: Failure) -> SocketAddr {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut client = None;
            let mut held: Option<(Vec<u8>, SocketAddr)> = None;
            let mut count = 0;
            let mut buffer = [0; 4096];
            let deadline = Instant::now() + TIMEOUT;
            while Instant::now() < deadline {
                let Ok((length, from)) = socket.recv_from(&mut buffer) else {
                    if let Some((data, to)) = held.take() {
                        socket.send_to(&data, to).ok();
                    }
                    continue;
                };
                if from != server {
                    client = Some(from);
                }
                let to = if from == server {
                    client.unwrap()
                } else {
                    server
                };
                let data = &buffer[..length];
                count += 1;
                match failure {
                    Failure::Loss if count == 1 || count == 4 => {}
                    Failure::Duplicate => {
                        socket.send_to(data, to).ok();
                        socket.send_to(data, to).ok();
                    }
                    Failure::Delay => match held.take() {
                        Some((previous, previous_to)) => {
                            socket.send_to(data, to).ok();
                            socket.send_to(&previous, previous_to).ok();
                        }
                        None => held = Some((data.to_vec(), to)),
                    },
                    _ => {
                        socket.send_to(data, to).ok();
                    }
                }
            }
        });
        address
    }

    fn echo_failure(failure: Failure) {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            socket_proxy(address, failure),
            b"ping".to_vec(),
            sender,
        );

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
    }

    #[test]
    fn loss() {
        echo_failure(Failure::Loss);
    }

    #[test]
    fn duplicate() {
        echo_failure(Failure::Duplicate);
    }

    #[test]
    fn delay() {
        echo_failure(Failure::Delay);
    }

    #[test]
    fn unknown_issuer() {
        let (sender, _server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer(), security, sender);
        let (sender, client_events) = mpsc::channel();
        let config = Config::default();
        let _client = socket_connect_manager(
            config,
            &issuer(),
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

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
        let _client = socket_connect_manager(
            config,
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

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
        let _client = socket_connect_manager(
            config,
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            Vec::new(),
            sender,
        );

        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "invalid InvalidData"
        );
    }

    #[test]
    fn too_long() {
        let issuer = issuer();
        let (sender, server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let payload = vec![0; 101];
        let (sender, client_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new().set_max_message_length(100);
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            security,
            address,
            payload,
            sender,
        );

        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "fail InvalidInput"
        );
        assert_eq!(
            server_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert!(
            server_events
                .recv_timeout(Duration::from_millis(500))
                .is_err()
        );
    }

    struct ThreadHandler {
        callback: Sender<ThreadChannel<Message, Message>>,
    }

    impl EventListener<Message, Message> for ThreadHandler {}

    impl ListenerAdapter<Message, Message> for ThreadHandler {
        async fn on_ready(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
        ) -> io::Result<()> {
            self.callback.send(channel.thread_channel().clone()).ok();
            channel.on_ready();
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            channel.on_message_received(message);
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

    #[test]
    fn enqueue() {
        let issuer = issuer();
        let config = Arc::new(Config::default());
        let certificate = certificate(&issuer);
        let security = DefaultSecurityManagerBuilder::new().build();
        let (sender, channels) = mpsc::channel();
        let (callback, server_events) = mpsc::channel();
        let server = DefaultSocketManagerBuilder::new()
            .set_local_address("127.0.0.1:0".parse().unwrap())
            .add_event_listener_provider(move || {
                SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                )
            })
            .add_event_listener_provider(move || ThreadHandler {
                callback: sender.clone(),
            })
            .add_event_listener_provider(move || TestHandler {
                callback: callback.clone(),
                payload: Vec::new(),
            })
            .build()
            .unwrap();
        let channel = channels.recv_timeout(TIMEOUT).unwrap();
        let server_address = server.local_address();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let address = socket.local_addr().unwrap();
        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            vec![0; 1000],
            sender,
        );

        let mut buffer = [0; 4096];
        let (length, client_address) = socket.recv_from(&mut buffer).unwrap();
        socket.send_to(&buffer[..length], server_address).unwrap();
        let (length, _) = socket.recv_from(&mut buffer).unwrap();
        for _ in 0..20 {
            let message = Message::new(BytesMut::zeroed(1000), address);
            channel.send_message(message).complete().unwrap();
        }
        socket.send_to(&buffer[..length], client_address).unwrap();
        std::thread::spawn(move || {
            while let Ok((length, from)) = socket.recv_from(&mut buffer) {
                let to = if from == client_address {
                    server_address
                } else {
                    client_address
                };
                socket.send_to(&buffer[..length], to).ok();
            }
        });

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
    }

    struct SlowmodeHandler(Sender<bool>);

    impl EventListener<Message, Message> for SlowmodeHandler {}

    impl ListenerAdapter<Message, Message> for SlowmodeHandler {
        async fn on_ready(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
        ) -> io::Result<()> {
            let address = channel.remote_address().unwrap();
            for _ in 0..100 {
                let message = Message::new(BytesMut::zeroed(1000), address);
                channel.send_message(message).queue(drop, drop)?;
            }
            Ok(())
        }

        async fn on_channel_update_slowmode(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
        ) -> io::Result<()> {
            self.0.send(channel.is_locked()).ok();
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            _channel: &mut DatagramChannel<Message, Message>,
            _message: Message,
        ) -> io::Result<()> {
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

    #[test]
    fn slowmode() {
        let issuer = issuer();
        let (sender, _server_events) = mpsc::channel();
        let security = DefaultSecurityManagerBuilder::new();
        let (_server, address) = socket_accept_manager(&issuer, security, sender);
        let config = Arc::new(Config::default());
        let certificate = certificate(&issuer);
        let provider = Arc::new(aws_lc_rs::default_provider());
        let issuer_manager = WebPkiServerVerifier::builder_with_provider(roots(&issuer), provider)
            .build()
            .unwrap();
        let security = DefaultSecurityManagerBuilder::new()
            .set_issuer_manager(issuer_manager)
            .build();
        let (sender, client_events) = mpsc::channel();
        let _client = DefaultSocketManagerBuilder::new()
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
            .add_event_listener_provider(move || SlowmodeHandler(sender.clone()))
            .build()
            .unwrap();

        assert!(client_events.recv_timeout(TIMEOUT).unwrap());
        assert!(!client_events.recv_timeout(TIMEOUT).unwrap());
    }
}
