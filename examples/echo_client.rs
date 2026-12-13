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

use bytes::BytesMut;
use dimpl::{Config, DtlsCertificate};
use libudp::entities::channel::concrete::ThreadChannel;
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::events::GenericEvent;
use libudp::hooks::{EventListener, ListenerAdapter};
use libudp::requests::sockactions::SocketAction;
use libudp::{DefaultSocketManagerBuilder, ManagerBase, Message};
use libudp_dtls::DefaultSecurityManagerBuilder;
use libudp_dtls::events::{SecurityInvalidEvent, SecurityReadyEvent};
use libudp_dtls::handle::SecurityHandler;
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName};
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::{env, fs, io};

type Channel = DatagramChannel<Message, Message>;
type Thread = ThreadChannel<Message, Message>;

struct EchoClientExample {
    // Gets the channel once the handshake is complete, and None once it is disconnected
    ready: Sender<Option<Thread>>,
}

// The events of libdtls are user defined events of libudp. on_generic_event gets them
impl EventListener<Message, Message> for EchoClientExample {
    async fn on_generic_event(
        &mut self,
        channel: &mut Channel,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            // Fired right before on_ready, once the handshake is complete
            println!("Connected with {:?}", event.protocol());
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            // Fired instead of on_ready, the channel is closed right after it
            println!("Handshake failed: {}", event.error());
        } else {
            // Every other event is passed on to the next listener
            channel.on_generic_event(event);
        }
        Ok(())
    }
}

impl ListenerAdapter<Message, Message> for EchoClientExample {
    // Gets called once the handshake is complete, everything sent from here on is encrypted
    async fn on_ready(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.ready.send(Some(channel.thread_channel().clone())).ok();
        Ok(())
    }

    // Gets called for every decrypted message of the server
    async fn on_message_received(
        &mut self,
        _channel: &mut Channel,
        message: Message,
    ) -> io::Result<()> {
        println!("{}", String::from_utf8_lossy(message.data()));
        Ok(())
    }

    // Gets called once the channel is closed, or the handshake failed
    async fn on_channel_disconnect(&mut self, channel: &mut Channel) -> io::Result<()> {
        self.ready.send(None).ok();
        channel.on_channel_disconnect();
        Ok(())
    }

    // It handles every message sent by this listener, the handler encrypts it
    async fn write(&mut self, channel: &mut Channel, message: Message) -> io::Result<()> {
        channel.write(message)
    }
}

// Sends every line of the input to the server of the other example, and prints its answers:
//   cargo run --example echo_client -- [address] [certificate.der]
//
// Start the server first, it writes the certificate this client trusts: cargo run --example echo_server
fn main() -> Result<(), Box<dyn Error>> {
    let address: SocketAddr = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:8443"))
        .parse()?;
    let path = env::args()
        .nth(2)
        .unwrap_or_else(|| String::from("localhost.der"));

    // Trusts only the certificate of the server. Without a verifier, the roots of the operating system are trusted
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read(path)?))?;
    let provider = Arc::new(aws_lc_rs::default_provider());
    let issuer_manager =
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build()?;

    // The engine of the server requires a certificate from the client too
    let data = rcgen::generate_simple_self_signed(vec![String::from("client")])?;
    let certificate = DtlsCertificate {
        certificate: data.cert.der().to_vec(),
        private_key: data.signing_key.serialize_der(),
    };

    let config = Arc::new(Config::default());
    let security = DefaultSecurityManagerBuilder::new()
        .set_issuer_manager(issuer_manager)
        .build();
    let (ready, channels) = mpsc::channel();
    let manager = DefaultSocketManagerBuilder::new()
        // A connected socket is the client, it starts the handshake once the socket is bound
        .set_remote_address(address)
        // The handler goes first, so it sees the channel before your listener does
        // The certificate of the server is checked against this name
        .add_event_listener_provider(move || {
            SecurityHandler::new(
                Arc::clone(&config),
                certificate.clone(),
                Arc::clone(&security),
            )
            .set_endpoint(ServerName::try_from("localhost").unwrap())
        })
        .add_event_listener_provider(move || EchoClientExample {
            ready: ready.clone(),
        })
        .build()?;

    // Sends the lines from this thread until the input ends, then closes the session with a close_notify alert
    // Every line is one message, and one record, so it has to fit into a single datagram
    if let Ok(Some(channel)) = channels.recv() {
        for line in io::stdin().lines() {
            let message = Message::new(BytesMut::from(line?.as_bytes()), address);
            channel.send_message(message).complete()?;
        }
        channel.close()?;
        channels.recv().ok();
    }
    manager.shutdown();
    Ok(())
}
