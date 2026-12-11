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
use crate::managers::IssuerManager;
use bytes::BytesMut;
use dimpl::{Dtls, Output};
use libudp::Message;
use libudp::entities::channel::middleman::DatagramChannel;
use std::collections::VecDeque;
use std::io;
use std::mem;
use std::net::SocketAddr;
use std::time::Instant;

#[derive(Debug)]
pub(crate) struct Session {
    pub(crate) engine: Dtls,
    issuer_manager: Option<IssuerManager>,
    verified: bool,
    pub(crate) ready: bool,
    pub(crate) queue: VecDeque<BytesMut>,
    pub(crate) timeout: Instant,
}

impl Session {
    pub(crate) fn new(engine: Dtls, issuer_manager: Option<IssuerManager>) -> Self {
        Self {
            engine,
            issuer_manager,
            verified: false,
            ready: false,
            queue: VecDeque::new(),
            timeout: Instant::now(),
        }
    }

    pub(crate) fn process(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
    ) -> io::Result<bool> {
        let mut buffer = vec![0; usize::from(u16::MAX)];
        let mut written = false;
        let mut closed = false;
        self.timeout = loop {
            match self.engine.poll_output(&mut buffer) {
                Output::Packet(packet) => written |= write(channel, address, packet),
                Output::BufferTooSmall { needed } => buffer.resize(needed, 0),
                Output::Timeout(timeout) => break timeout,
                Output::CloseNotify => closed = true,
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
            Output::Connected => self.set_handshake_success(channel, address)?,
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
        channel.on_generic_event(Box::new(SecurityReadyEvent::new(address, protocol)));
        if channel.remote_address().is_some() {
            channel.on_ready();
        }
        self.enqueue()
    }

    fn enqueue(&mut self) -> io::Result<()> {
        let engine = &mut self.engine;
        for data in mem::take(&mut self.queue) {
            engine.send_application_data(&data).map_err(invalid)?;
        }
        Ok(())
    }

    fn verify(&mut self, certificate: &[u8]) -> io::Result<()> {
        if let Some(manager) = &self.issuer_manager {
            manager.verify(certificate)?;
            self.verified = true;
        }
        Ok(())
    }

    fn is_verified(&self) -> bool {
        let manager = self.issuer_manager.as_ref();
        self.verified || !manager.is_some_and(IssuerManager::is_required)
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
