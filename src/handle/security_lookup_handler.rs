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

use crate::handle::SecurityHandler;
use crate::utils::SessionController;
use libudp::Message;
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::events::GenericEvent;
use libudp::hooks::{EventListener, ListenerAdapter};
use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;

/// Handler that accepts DTLS and plaintext datagrams on the same socket.
///
/// A remote address without a session starts one with a datagram that starts a DTLS handshake, which goes to the
/// specified [`SecurityHandler`]. Every other datagram of it goes to the next listeners unchanged, as plaintext. Once a
/// remote address has a session, only its DTLS records go to the handler, and its plaintext datagrams are dropped, so
/// nobody can send plaintext in the name of a verified remote address.
///
/// Messages written to a remote address with a session are encrypted, and messages written to a remote address that
/// sent plaintext are sent in plaintext. Every other message fails with [`NotConnected`](io::ErrorKind::NotConnected),
/// also after the session of its remote address has ended, so nothing meant for a session is sent in plaintext. The
/// remote addresses that sent plaintext are kept up to the [`session_limit`](crate::SecurityManager::session_limit);
/// beyond it, an arbitrary one is removed.
///
/// A message does not tell whether it was encrypted: the next listeners know it from the
/// [`SecurityReadyEvent`](crate::events::SecurityReadyEvent) of its remote address. On a connected socket everything
/// goes to the handler.
#[derive(Debug)]
pub struct SecurityLookupHandler {
    handler: SecurityHandler,
    plaintext: HashSet<SocketAddr>,
}

impl SecurityLookupHandler {
    /// Creates a new lookup handler for the specified handler.
    pub fn new(handler: SecurityHandler) -> Self {
        Self {
            handler,
            plaintext: HashSet::new(),
        }
    }

    fn insert(&mut self, address: SocketAddr) {
        let limit = self.handler.manager.session_limit;
        if limit != 0 && self.plaintext.len() >= limit && !self.plaintext.contains(&address) {
            let removed = self.plaintext.iter().next().copied();
            removed.map(|removed| self.plaintext.remove(&removed));
        }
        self.plaintext.insert(address);
    }
}

impl EventListener<Message, Message> for SecurityLookupHandler {
    async fn handle_event(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        self.handler.handle_event(channel, event).await
    }
}

impl ListenerAdapter<Message, Message> for SecurityLookupHandler {
    async fn on_ready(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
    ) -> io::Result<()> {
        self.handler.on_ready(channel).await
    }

    async fn on_message_received(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        message: Message,
    ) -> io::Result<()> {
        if channel.remote_address().is_some() {
            return self.handler.on_message_received(channel, message).await;
        }
        let Some(address) = message.address().as_socket() else {
            return Ok(());
        };
        let controller = &self.handler.controller;
        let has_session = SessionController::lock(controller)
            .sessions
            .contains_key(&address);
        match (has_session, &message.data()[..]) {
            (true, [20..=63, ..]) | (false, [22, 0xFE, 0xFD | 0xFF, ..]) => {
                self.plaintext.remove(&address);
            }
            (true, _) => return Ok(()),
            (false, _) => {
                self.insert(address);
                channel.on_message_received(message);
                return Ok(());
            }
        }
        self.handler.on_message_received(channel, message).await
    }

    async fn on_channel_disconnect(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
    ) -> io::Result<()> {
        self.handler.on_channel_disconnect(channel).await
    }

    async fn write(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        message: Message,
    ) -> io::Result<()> {
        if message
            .address()
            .as_socket()
            .is_some_and(|address| self.plaintext.contains(&address))
        {
            return channel.write(message);
        }
        self.handler.write(channel, message).await
    }

    async fn close(&mut self, channel: &mut DatagramChannel<Message, Message>) -> io::Result<()> {
        self.handler.close(channel).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DefaultSecurityManagerBuilder;
    use crate::handle::security_handler::tests::{
        TIMEOUT, certificate, issuer, socket_connect_manager,
    };
    use bytes::BytesMut;
    use dimpl::Config;
    use libudp::entities::channel::concrete::ThreadChannel;
    use libudp::{DefaultSocketManagerBuilder, SocketManager};
    use std::net::UdpSocket;
    use std::sync::Arc;
    use std::sync::mpsc::{self, Receiver, Sender};
    use std::time::Duration;

    struct EchoHandler {
        callback: Sender<String>,
        channels: Sender<ThreadChannel<Message, Message>>,
    }

    impl EventListener<Message, Message> for EchoHandler {}

    impl ListenerAdapter<Message, Message> for EchoHandler {
        async fn on_ready(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
        ) -> io::Result<()> {
            self.channels.send(channel.thread_channel().clone()).ok();
            Ok(())
        }

        async fn on_message_received(
            &mut self,
            channel: &mut DatagramChannel<Message, Message>,
            message: Message,
        ) -> io::Result<()> {
            let data = String::from_utf8_lossy(message.data()).into_owned();
            self.callback.send(data).ok();
            let address = message.address().as_socket().unwrap();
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

    fn socket_lookup_manager() -> (
        SocketManager,
        Receiver<String>,
        ThreadChannel<Message, Message>,
        rcgen::CertifiedIssuer<'static, rcgen::KeyPair>,
    ) {
        let issuer = issuer();
        let config = Arc::new(Config::default());
        let certificate = certificate(&issuer);
        let security = DefaultSecurityManagerBuilder::new().build();
        let (callback, messages) = mpsc::channel();
        let (sender, channels) = mpsc::channel();
        let manager = DefaultSocketManagerBuilder::new()
            .set_local_address("127.0.0.1:0".parse().unwrap())
            .add_event_listener_provider(move || {
                SecurityLookupHandler::new(SecurityHandler::new(
                    Arc::clone(&config),
                    certificate.clone(),
                    Arc::clone(&security),
                ))
            })
            .add_event_listener_provider(move || EchoHandler {
                callback: callback.clone(),
                channels: sender.clone(),
            })
            .build()
            .unwrap();
        let channel = channels.recv_timeout(TIMEOUT).unwrap();
        (manager, messages, channel, issuer)
    }

    fn write(channel: &ThreadChannel<Message, Message>, address: SocketAddr) -> io::ErrorKind {
        let message = Message::new(BytesMut::from(&b"pong"[..]), address);
        let (sender, results) = mpsc::channel();
        let failure = sender.clone();
        channel.send_message(message).queue(
            move |()| sender.send(io::ErrorKind::Other).unwrap(),
            move |error| failure.send(error.kind()).unwrap(),
        );
        results.recv_timeout(TIMEOUT).unwrap()
    }

    #[test]
    fn lookup() {
        let (server, messages, channel, issuer) = socket_lookup_manager();
        let address = server.local_address();
        let (sender, client_events) = mpsc::channel();
        let client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            address,
            b"ping".to_vec(),
            sender,
        );
        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );
        assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "echo");
        assert_eq!(messages.recv_timeout(TIMEOUT).unwrap(), "ping");

        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        socket.send_to(b"hello", address).unwrap();
        let mut buffer = [0; 64];
        let (length, _) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..length], b"hello");
        assert_eq!(messages.recv_timeout(TIMEOUT).unwrap(), "hello");

        let unknown = UdpSocket::bind("127.0.0.1:0").unwrap();
        let unknown = unknown.local_addr().unwrap();
        assert_eq!(write(&channel, unknown), io::ErrorKind::NotConnected);
        let client = client.local_address();
        let deadline = std::time::Instant::now() + TIMEOUT;
        while write(&channel, client) != io::ErrorKind::NotConnected {
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn plaintext_session() {
        let (server, messages, _channel, issuer) = socket_lookup_manager();
        let address = server.local_address();
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let proxy = socket.local_addr().unwrap();
        let (sender, client_events) = mpsc::channel();
        let _client = socket_connect_manager(
            Config::default(),
            &issuer,
            DefaultSecurityManagerBuilder::new(),
            proxy,
            Vec::new(),
            sender,
        );
        let mut buffer = [0; 4096];
        let (length, client) = socket.recv_from(&mut buffer).unwrap();
        socket.send_to(&buffer[..length], address).unwrap();
        let proxy = socket.try_clone().unwrap();
        std::thread::spawn(move || {
            while let Ok((length, from)) = proxy.recv_from(&mut buffer) {
                let to = if from == client { address } else { client };
                proxy.send_to(&buffer[..length], to).ok();
            }
        });
        assert_eq!(
            client_events.recv_timeout(TIMEOUT).unwrap(),
            "ready DTLS1_3"
        );

        socket.send_to(b"hello", address).unwrap();

        assert!(messages.recv_timeout(Duration::from_millis(500)).is_err());
    }
}
