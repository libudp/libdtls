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

use dimpl::{Config, DtlsCertificate};
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::events::GenericEvent;
use libudp::hooks::{EventListener, ListenerAdapter};
use libudp::{DefaultSocketManagerBuilder, Message};
use libudp_dtls::DefaultSecurityManagerBuilder;
use libudp_dtls::events::{SecurityInactiveEvent, SecurityInvalidEvent, SecurityReadyEvent};
use libudp_dtls::handle::SecurityHandler;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::{env, fs, io, thread};

type Channel = DatagramChannel<Message, Message>;

struct EchoServerExample;

// The events of libdtls are user defined events of libudp. on_generic_event gets them
impl EventListener<Message, Message> for EchoServerExample {
    async fn on_generic_event(
        &mut self,
        channel: &mut Channel,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            // Every remote address has its own session, and its own handshake
            println!(
                "Client {} connected with {:?}",
                event.remote_address(),
                event.protocol()
            );
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            // A client that failed the handshake or did not finish it in time
            println!(
                "Client {} failed: {}",
                event.remote_address(),
                event.error()
            );
        } else if let Some(event) = event.downcast_mut::<SecurityInactiveEvent>() {
            // A client that closed its session with a close_notify alert
            println!("Client {} disconnected", event.remote_address());
        } else {
            channel.on_generic_event(event);
        }
        Ok(())
    }
}

impl ListenerAdapter<Message, Message> for EchoServerExample {
    // Gets called for every decrypted message, and sends it back encrypted to the same address
    async fn on_message_received(
        &mut self,
        channel: &mut Channel,
        message: Message,
    ) -> io::Result<()> {
        channel.send_message(message).await
    }

    // It handles every message sent by this listener, the handler encrypts it
    async fn write(&mut self, channel: &mut Channel, message: Message) -> io::Result<()> {
        channel.write(message)
    }
}

// Runs a server that sends every message back:
//   cargo run --example echo_server -- [address]
//
// It writes its self-signed certificate to localhost.der, the other example trusts it:
//   cargo run --example echo_client
fn main() -> Result<(), Box<dyn Error>> {
    let address: SocketAddr = env::args()
        .nth(1)
        .unwrap_or_else(|| String::from("127.0.0.1:8443"))
        .parse()?;

    // A certificate for localhost. A real server loads its certificate and key with PemObject
    let data = rcgen::generate_simple_self_signed(vec![String::from("localhost")])?;
    fs::write("localhost.der", data.cert.der())?;
    let certificate = DtlsCertificate {
        certificate: data.cert.der().to_vec(),
        private_key: data.signing_key.serialize_der(),
    };

    // The engine requires a certificate from every client, but only a verifier checks it
    let config = Arc::new(Config::default());
    // At most 256 clients at the same time, the messages of others are dropped
    let security = DefaultSecurityManagerBuilder::new()
        .set_session_limit(256)
        .build();
    let manager = DefaultSocketManagerBuilder::new()
        .set_local_address(address)
        // The handler goes first, so it sees the channel before your listener does
        // A socket that is not connected is the server, with one session for every remote address
        .add_event_listener_provider(move || {
            SecurityHandler::new(
                Arc::clone(&config),
                certificate.clone(),
                Arc::clone(&security),
            )
        })
        .add_event_listener_provider(|| EchoServerExample)
        .build()?;
    println!("Server listening on address: {}", manager.local_address());

    // The socket manager runs on its own threads, so keep the main thread alive
    loop {
        thread::park();
    }
}
