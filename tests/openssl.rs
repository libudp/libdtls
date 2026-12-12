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
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::events::GenericEvent;
use libudp::hooks::{EventListener, ListenerAdapter};
use libudp::requests::sockactions::SocketAction;
use libudp::{DefaultSocketManagerBuilder, Message, SocketManager};
use libudp_dtls::DefaultSecurityManagerBuilder;
use libudp_dtls::events::SecurityReadyEvent;
use libudp_dtls::handle::SecurityHandler;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use std::io::{self, BufRead, BufReader, Write};
use std::net::{SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver, Sender};
use std::time::Duration;
use std::{env, fs, thread};

const TIMEOUT: Duration = Duration::from_secs(10);

struct TestHandler {
    callback: Sender<String>,
}

impl EventListener<Message, Message> for TestHandler {
    async fn on_generic_event(
        &mut self,
        _channel: &mut DatagramChannel<Message, Message>,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            self.callback
                .send(format!("ready {:?}", event.protocol()))
                .ok();
        }
        Ok(())
    }
}

impl ListenerAdapter<Message, Message> for TestHandler {
    async fn on_ready(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
    ) -> io::Result<()> {
        if let Some(address) = channel.remote_address() {
            let message = Message::new(BytesMut::from(&b"ping\n"[..]), address);
            channel.send_message(message).queue(drop, drop)?;
        }
        Ok(())
    }

    async fn on_message_received(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        message: Message,
    ) -> io::Result<()> {
        if channel.remote_address().is_none() {
            return channel.send_message(message).await;
        }
        let text = String::from_utf8_lossy(message.data()).trim().to_owned();
        self.callback.send(text).ok();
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

struct Process {
    child: Child,
    input: ChildStdin,
    lines: Receiver<String>,
}

impl Process {
    fn start(directory: &Path, arguments: &[&str]) -> Self {
        let mut child = Command::new("openssl")
            .args(arguments)
            .current_dir(directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("openssl must be installed");
        let input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                sender.send(line.trim().to_owned()).ok();
            }
        });
        Self {
            child,
            input,
            lines,
        }
    }

    fn send(&mut self, text: &str) {
        self.input.write_all(text.as_bytes()).unwrap();
        self.input.flush().unwrap();
    }

    fn wait(&self, expected: &str) {
        loop {
            let line = self.lines.recv_timeout(TIMEOUT).unwrap();
            if line == expected {
                return;
            }
        }
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        self.child.kill().ok();
        self.child.wait().ok();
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

fn directory(name: &str, certificate: &DtlsCertificate) -> PathBuf {
    let directory = env::temp_dir().join(format!("libdtls-{name}-{}", std::process::id()));
    fs::create_dir_all(&directory).unwrap();
    fs::write(directory.join("certificate.der"), &certificate.certificate).unwrap();
    fs::write(directory.join("key.der"), &certificate.private_key).unwrap();
    directory
}

fn address() -> SocketAddr {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn socket_manager(
    issuer: &CertifiedIssuer<'static, KeyPair>,
    address: Option<SocketAddr>,
    callback: Sender<String>,
) -> SocketManager {
    let config = Arc::new(Config::default());
    let certificate = certificate(issuer);
    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();
    let provider = Arc::new(aws_lc_rs::default_provider());
    let issuer_manager = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .unwrap();
    let security = DefaultSecurityManagerBuilder::new()
        .set_issuer_manager(issuer_manager)
        .build();
    let mut builder =
        DefaultSocketManagerBuilder::new().set_local_address("127.0.0.1:0".parse().unwrap());
    if let Some(address) = address {
        builder = builder.set_remote_address(address);
    }
    builder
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
        })
        .build()
        .unwrap()
}

#[test]
#[ignore = "requires openssl"]
fn openssl_client() {
    let issuer = issuer();
    let (sender, server_events) = mpsc::channel();
    let server = socket_manager(&issuer, None, sender);
    let directory = directory("client", &certificate(&issuer));
    let connect = server.local_address().to_string();
    let mut client = Process::start(
        &directory,
        &[
            "s_client",
            "-dtls1_2",
            "-connect",
            &connect,
            "-cert",
            "certificate.der",
            "-certform",
            "DER",
            "-key",
            "key.der",
            "-keyform",
            "DER",
            "-quiet",
        ],
    );

    assert_eq!(
        server_events.recv_timeout(TIMEOUT).unwrap(),
        "ready DTLS1_2"
    );
    client.send("ping\n");
    client.wait("ping");
}

#[test]
#[ignore = "requires openssl"]
fn openssl_server() {
    let issuer = issuer();
    let directory = directory("server", &certificate(&issuer));
    let address = address();
    let accept = address.port().to_string();
    let mut server = Process::start(
        &directory,
        &[
            "s_server",
            "-dtls1_2",
            "-accept",
            &accept,
            "-cert",
            "certificate.der",
            "-certform",
            "DER",
            "-key",
            "key.der",
            "-keyform",
            "DER",
            "-naccept",
            "1",
        ],
    );
    server.wait("ACCEPT");
    let (sender, client_events) = mpsc::channel();
    let _client = socket_manager(&issuer, Some(address), sender);

    assert_eq!(
        client_events.recv_timeout(TIMEOUT).unwrap(),
        "ready DTLS1_2"
    );
    server.wait("ping");
    server.send("pong\n");
    assert_eq!(client_events.recv_timeout(TIMEOUT).unwrap(), "pong");
}
