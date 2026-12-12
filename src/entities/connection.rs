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

use crate::events::SecurityReadyEvent;
use bytes::BytesMut;
use dimpl::{Dtls, KeyingMaterial, Output, SrtpProfile};
use libudp::Message;
use libudp::entities::channel::middleman::DatagramChannel;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Debug)]
pub(crate) struct Connection {
    pub(crate) engine: Dtls,
    policy: Option<SecurityPolicy>,
    verified: bool,
    pub(crate) ready: bool,
    pub(crate) queue: VecDeque<BytesMut>,
    pub(crate) timeout: Instant,
    pub(crate) heartbeat_start_time: Instant,
}

#[derive(Debug)]
enum SecurityPolicy {
    Connect(Arc<dyn ServerCertVerifier>, ServerName<'static>),
    Accept(Arc<dyn ClientCertVerifier>),
}

impl Connection {
    pub(crate) fn connect(
        mut engine: Dtls,
        policy: Option<(Arc<dyn ServerCertVerifier>, ServerName<'static>)>,
    ) -> Self {
        engine.set_active(true);
        let policy = policy.map(|(manager, endpoint)| SecurityPolicy::Connect(manager, endpoint));
        Self::new(engine, policy)
    }

    pub(crate) fn accept(engine: Dtls, manager: Option<Arc<dyn ClientCertVerifier>>) -> Self {
        Self::new(engine, manager.map(SecurityPolicy::Accept))
    }

    fn new(engine: Dtls, policy: Option<SecurityPolicy>) -> Self {
        Self {
            engine,
            policy,
            verified: false,
            ready: false,
            queue: VecDeque::new(),
            timeout: Instant::now(),
            heartbeat_start_time: Instant::now(),
        }
    }

    pub(crate) fn deadline(&self, afk_timeout: Option<Duration>) -> Instant {
        match afk_timeout {
            Some(afk_timeout) if self.ready => {
                self.timeout.min(self.heartbeat_start_time + afk_timeout)
            }
            _ => self.timeout,
        }
    }

    pub(crate) fn is_expired(&self, afk_timeout: Option<Duration>, now: Instant) -> bool {
        afk_timeout
            .is_some_and(|afk_timeout| self.ready && self.heartbeat_start_time + afk_timeout <= now)
    }

    pub(crate) fn process(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
        buffer: &mut Vec<u8>,
    ) -> io::Result<bool> {
        let mut written = false;
        let mut closed = false;
        let mut connected = false;
        let mut secret_data = None;
        self.timeout = loop {
            let output = self.engine.poll_output(buffer);
            if connected && !matches!(output, Output::KeyingMaterial(..)) {
                connected = false;
                self.set_handshake_success(channel, address, secret_data.take())?;
            }
            match output {
                Output::Packet(packet) => written |= write(channel, address, packet),
                Output::BufferTooSmall { needed } => buffer.resize(needed, 0),
                Output::Timeout(timeout) if !self.ready || self.queue.is_empty() => break timeout,
                Output::Timeout(_) => self.enqueue()?,
                Output::CloseNotify => closed = true,
                Output::Connected => connected = true,
                Output::KeyingMaterial(data, profile) => {
                    secret_data = Some((Arc::new(data), profile));
                }
                output => self.handle(channel, address, output)?,
            }
        };
        if written {
            channel.flush();
        }
        Ok(closed)
    }

    fn handle(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
        output: Output<'_>,
    ) -> io::Result<()> {
        match output {
            Output::PeerCert(certificate) => self.verify(certificate)?,
            Output::ApplicationData(data) => {
                channel.on_message_received(Message::new(BytesMut::from(data), address));
            }
            _ => {}
        }
        Ok(())
    }

    fn set_handshake_success(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
        secret_data: Option<(Arc<KeyingMaterial>, SrtpProfile)>,
    ) -> io::Result<()> {
        if self.ready {
            return Ok(());
        } else if !self.is_verified() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                rustls::Error::NoCertificatesPresented,
            ));
        }
        self.ready = true;
        let protocol = self
            .engine
            .protocol_version()
            .expect("protocol is negotiated by the handshake");
        let event = SecurityReadyEvent::new(address, protocol, secret_data);
        channel.on_generic_event(Box::new(event));
        if channel.remote_address().is_some() {
            channel.on_ready();
        }
        Ok(())
    }

    fn enqueue(&mut self) -> io::Result<()> {
        if let Some(data) = self.queue.pop_front() {
            self.engine.send_application_data(&data).map_err(invalid)?;
        }
        Ok(())
    }

    fn verify(&mut self, certificate: &[u8]) -> io::Result<()> {
        if let Some(policy) = &self.policy {
            policy.verify(certificate)?;
            self.verified = true;
        }
        Ok(())
    }

    fn is_verified(&self) -> bool {
        let policy = self.policy.as_ref();
        self.verified || !policy.is_some_and(SecurityPolicy::is_required)
    }
}

impl SecurityPolicy {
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

    fn is_required(&self) -> bool {
        match self {
            Self::Connect(..) => true,
            Self::Accept(manager) => manager.client_auth_mandatory(),
        }
    }
}

fn write(
    channel: &mut DatagramChannel<Message, Message>,
    address: SocketAddr,
    data: &[u8],
) -> bool {
    channel
        .write(Message::new(BytesMut::from(data), address))
        .is_ok()
}

pub(crate) fn invalid(error: dimpl::Error) -> io::Error {
    match error {
        dimpl::Error::Timeout(_) => io::Error::new(io::ErrorKind::TimedOut, error),
        _ => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}
