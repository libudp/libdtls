# libdtls

This open source library is intended for encrypting the messages of [libudp](https://github.com/libudp/libudp) with
DTLS, using [dimpl](https://github.com/algesten/dimpl). It provides event based functionality to build clients and
servers of any kind, without changing the rest of your application.

## Overview

The core concepts of libdtls have been developed to make encrypting datagrams easy:

1. Interaction  
    Providing the `SecurityHandler` to encrypt every channel with DTLS 1.2 or 1.3, on the client and the server side,
    with one session for each remote address.
2. Event System  
    Providing simplified events for the handshake, to respond to its result and the end of a session without much
    hassle.
3. Setup  
    Taking the configuration of dimpl as it is, and verifying the certificate of the remote side with rustls, with the
    platform verifier to trust the roots of the operating system out of the box.

You can learn more by referencing our [documentation](https://docs.rs/libudp-dtls).

## Installation

This library is available on crates.io. The latest version is always shown in the
[GitHub Release](https://github.com/libudp/libdtls/releases/latest).

```toml
[dependencies]
libudp-dtls = "$VERSION" # replace $VERSION with the latest version
libudp = "0.8" # required for the SocketManager the handler is added to
dimpl = "0.9" # required for the configuration and the certificate of the handler
rustls = "0.23" # required for the verifiers of the certificates
```

The minimum Rust version supported by libdtls is **Rust 1.89**.

## Examples

We provide a [client](examples/echo_client.rs) and a [server](examples/echo_server.rs) as examples to introduce you to
libdtls. Here are some possible use-cases:

### Client

Simply connecting to a server, trusting the roots of the operating system:

```rust
fn main() -> Result<(), Box<dyn Error>> {
    let config = Arc::new(Config::default());
    // The certificate of the client, which the server requires by default
    let certificate = DtlsCertificate { certificate, private_key };
    // Without a verifier of its own, the handler trusts the roots of the operating system
    let security = DefaultSecurityManagerBuilder::new().build();

    // The handler goes first, so it sees the channel before your listener does
    let manager = DefaultSocketManagerBuilder::new()
        .set_remote_address(address)
        .add_event_listener_provider(move || {
            let endpoint = ServerName::try_from("example.com").unwrap();
            SecurityHandler::new(Arc::clone(&config), certificate.clone(), Arc::clone(&security))
                .set_endpoint(endpoint)
        })
        .add_event_listener_provider(|| GameClient) // gets on_ready once the handshake is complete
        .build()?;
    Ok(())
}
```

### Server

Accepting clients with the certificate and the key from DER files:

```rust
fn main() -> Result<(), Box<dyn Error>> {
    let certificate = DtlsCertificate {
        certificate: fs::read("certificate.der")?,
        private_key: fs::read("key.der")?,
    };
    let config = Arc::new(Config::default());
    let security = DefaultSecurityManagerBuilder::new()
        .set_session_limit(256)
        .build();

    let manager = DefaultSocketManagerBuilder::new()
        .set_local_address("0.0.0.0:4433".parse()?)
        .add_event_listener_provider(move || {
            SecurityHandler::new(Arc::clone(&config), certificate.clone(), Arc::clone(&security))
        })
        .add_event_listener_provider(|| GameServer)
        .build()?;
    println!("Server listening on address: {}", manager.local_address());
    Ok(())
}
```

A connected socket is the client: it starts the handshake with its remote address once the socket is bound. A socket
that is not connected is the server: every new remote address starts a session of its own, and your listeners get the
decrypted messages of every address on the same channel. The settings of the handler, like the maximum number of
sessions, are kept in one `SecurityManager` shared by every channel, which you create with
`DefaultSecurityManagerBuilder`.

### Using Events

The handler provides a number of events to tell your listeners about the sessions, each with the remote address it
belongs to:

* `SecurityReadyEvent` - Fired once the handshake is complete, with the protocol
* `SecurityInvalidEvent` - Fired if the handshake fails, times out or the certificate is not trusted, on a connected
  socket the channel is closed right after
* `SecurityInactiveEvent` - Fired once the session is closed with a `close_notify` alert, by the remote side or by a
  `SecurityDisconnectEvent`
* `SecurityShutdownEvent` - Fired if the session ends without a `close_notify` alert, so messages might be missing,
  unless your listener closed the channel first

To close the session of a single remote address, and keep the others, your listener sends a `SecurityDisconnectEvent`
with `send_event`.

Your event listener could look like this:

```rust
impl EventListener<Message, Message> for GameServer {
    async fn on_generic_event(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            println!("{} connected with {:?}", event.address(), event.protocol());
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            println!("{} failed: {}", event.address(), event.error());
        }
        Ok(())
    }
}
```

## Setup

Every setting of the session itself is configured on the `Config` of dimpl, so take a close look at the documentation
of dimpl as well:

- `handshake_timeout` to end the handshake if it takes too long
- `mtu` to set the largest datagram the handshake is split into
- `require_client_certificate` to accept clients without a certificate
- `use_server_cookie` to turn off the cookie exchange, which checks the address of a client before the server does any
  expensive work
- `flight_start_rto` and `flight_retries` to resend the messages of the handshake that got lost
- `dtls12_cipher_suites`, `dtls13_cipher_suites` and `kx_groups` to limit the algorithms

The handler itself has a few settings, which you collect in a `SecurityManager` with `DefaultSecurityManagerBuilder`:

- `set_session_limit` to limit the sessions of a server; a new address replaces a session whose handshake is not
  complete, or is dropped if every handshake is complete
- `set_max_message_length` to fail the messages that would not fit into the buffer of the remote side
- `set_afk_timeout` to end the sessions that receive nothing for too long, since a remote side can go away without a
  `close_notify` alert
- `set_issuer_manager` to verify the certificate of the server with your own roots, instead of the roots of the
  operating system
- `set_accept_issuer_manager` to verify the certificates of the clients, for instance with `WebPkiClientVerifier`

The name the certificate of the server is verified against is set on the handler with `set_endpoint`. Without it, the
IP address of the server is used.

To use a pre-shared key instead of certificates, set it in the configuration with `with_psk_client` or
`with_psk_server` and create the handler with `SecurityHandler::create`. The sessions use DTLS 1.2, the only version
dimpl supports with a pre-shared key.

To accept DTLS and plaintext datagrams on the same server socket, wrap the handler in a `SecurityLookupHandler`. A
remote address starts a session with a DTLS handshake, and everything else it sends goes to your listeners as
plaintext. A remote address with a session never gets or sends plaintext: its plaintext datagrams are dropped, and
your messages to it fail with `NotConnected` once its session has ended. Your listeners tell the encrypted remote
addresses by their `SecurityReadyEvent`.

There are a few limits to keep in mind:

- Only the certificate of the remote side is verified, without the rest of its chain, so it has to be signed by one of
  the roots directly
- Every message your listeners send is a single record, so it has to fit into a single datagram, and a message longer
  than `max_message_length`, 16 KiB by default, fails with `InvalidInput`
- The `buffer_size` of the `SocketManager` of the remote side has to fit the largest datagram, otherwise the datagram
  is cut off and its session ends, so lower `max_message_length` to fit it
- A certificate that is not trusted ends the handshake without an alert, so the remote side waits for its timeout

## libudp

libdtls is an extension of [libudp](https://github.com/libudp/libudp) and does not open any sockets on its own. The
`SecurityHandler` is an event listener of libudp, which decrypts every message before your listeners receive it and
encrypts every message they send. Everything else, like binding, threads and timers, is handled by the `SocketManager`
of libudp. You can learn more by referencing its [documentation](https://docs.rs/libudp).

## libtls

If you need the same over TCP, take a look at [libtls](https://github.com/libev/libtls). It is the TLS layer of
[libev](https://github.com/libev/libev), built the same way as libdtls is for libudp.

## Contributing to libdtls

If you want to contribute to libdtls, make sure to base your branch off of our **master** branch (or a feature-branch)
and create your PR into that **same** branch.

Please follow our [Contributing Guidelines](https://github.com/libudp/libdtls/blob/master/.github/CONTRIBUTING.md).
