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
    Taking the configuration of dimpl as it is, with verification of the certificate of the remote side by rustls,
    using the roots of the operating system by default.

You can learn more by referencing our [documentation](https://docs.rs/libudp-dtls).

## Installation

This library is available on crates.io. The latest version is always shown in the
[GitHub Release](https://github.com/libudp/libdtls/releases/latest).

```toml
[dependencies]
libudp-dtls = "$VERSION" # replace $VERSION with the latest version
libudp = "0.12" # required for the SocketManager the handler is added to
dimpl = "0.9" # required for the configuration and the certificate of the handler
rustls = "0.23" # required for the verification of the certificates
```

The minimum Rust version supported by libdtls is **Rust 1.89**.

## Examples

We provide a [client](examples/echo_client.rs) and a [server](examples/echo_server.rs) as examples to introduce you to
libdtls. Here are some possible use-cases:

### Client

Simply connecting to a server, with the roots of the operating system:

```rust
fn main() -> Result<(), Box<dyn Error>> {
    let config = Arc::new(Config::default());
    // The certificate of the client, which the server requires by default
    let certificate = DtlsCertificate { certificate, private_key };
    // Without an issuer manager of its own, the handler uses the roots of the operating system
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

A connected socket is the client, which starts the handshake with its remote address once the socket is bound. A
socket that is not connected is the server, which starts a session for each new remote address. Your listeners receive
the decrypted messages of every address on the same channel.

### Using Events

The handler provides a number of different events to tell your listeners about the sessions. Each event provides the
remote address of its session:

- `SecurityReadyEvent` - Indicates that the handshake of a session is complete, with its protocol and, if the remote
  side offered SRTP, the secret data and the profile for SRTP
- `SecurityInvalidEvent` - Indicates that the handshake failed, timed out or the certificate failed verification. On a
  connected socket the channel is closed right after
- `SecurityInactiveEvent` - Indicates that a session was closed with a `close_notify` alert, by the remote side or by
  a `SecurityDisconnectEvent`
- `SecurityShutdownEvent` - Indicates that a session ended without a `close_notify` alert, so messages might be
  missing. It is not fired if your listener closed the channel first

To close the session of a single remote address and keep the others, use `send_event` with a
`SecurityDisconnectEvent`.

Your event listener could look like this:

```rust
impl EventListener<Message, Message> for GameServer {
    async fn on_generic_event(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        mut event: Box<dyn GenericEvent>,
    ) -> io::Result<()> {
        if let Some(event) = event.downcast_mut::<SecurityReadyEvent>() {
            println!("{} connected with {:?}", event.remote_address(), event.protocol());
        } else if let Some(event) = event.downcast_mut::<SecurityInvalidEvent>() {
            println!("{} failed: {}", event.remote_address(), event.error());
        }
        Ok(())
    }
}
```

## Setup

Every setting of the session itself is configured on the `Config` of dimpl, so take a close look at the documentation
of dimpl as well:

- `handshake_timeout` - Ends the handshake if it takes too long
- `mtu` - Sets the largest datagram the handshake is split into
- `require_client_certificate` - Decides whether clients without a certificate are accepted
- `use_server_cookie` - Enables/Disables the cookie exchange, which checks the address of a client before the server
  does any expensive work
- `flight_start_rto` and `flight_retries` - Configure how often the lost messages of the handshake are sent again
- `dtls12_cipher_suites`, `dtls13_cipher_suites` and `kx_groups` - Limit the algorithms

The handler itself has a few settings, which are configured using the `DefaultSecurityManagerBuilder`. It builds one
`SecurityManager` shared by every channel:

- `set_session_limit` - Sets the maximum number of sessions of a server. A new address replaces a session whose
  handshake is not complete, or is dropped if every handshake is complete
- `set_max_message_length` - Sets the maximum length of a message, so the messages that would not fit into the buffer
  of the remote side fail
- `set_afk_timeout` - Sets the AFK timeout, which ends the sessions that receive nothing for too long, since a remote
  side can disconnect without a `close_notify` alert
- `set_issuer_manager` - Sets the issuer manager that verifies the certificate of the server, instead of the roots of
  the operating system
- `set_accept_issuer_manager` - Sets the issuer manager that verifies the certificates of the clients, for instance
  `WebPkiClientVerifier`
- `set_callback_pool` - Sets the thread pool that runs the steps of the handshake which might block, like signing with
  a key kept in a hardware security module

The certificate of the server is verified against the name set with `set_endpoint` on the handler. You can also choose
not to set it. In that case, the handler will use the IP address of the server.

If you want to use a pre-shared key instead of certificates, then you can set it with `with_psk_client` or
`with_psk_server` on the configuration and create the handler with `SecurityHandler::create`. In that case, the
sessions use DTLS 1.2, the only version dimpl supports with a pre-shared key.

If you want to accept DTLS and plaintext datagrams on the same server socket, then you can wrap the handler in a
`SecurityLookupHandler`. A remote address that starts a DTLS handshake gets a session, and everything else goes to your
listeners as plaintext. A remote address with a session never gets or sends plaintext: its plaintext datagrams are
dropped, and your messages to it fail with `NotConnected` once its session has ended. Your listeners can tell the
encrypted remote addresses by their `SecurityReadyEvent`.

There are a few limitations of the handler you should keep in mind:

- Only the certificate of the remote side is verified, without the rest of its chain. This means it has to be signed
  by one of the roots directly
- Every message your listeners send is a single record and has to fit into a single datagram. A message longer than
  `max_message_length`, 16 KiB by default, fails with `InvalidInput`
- The `buffer_size` of the `SocketManager` of the remote side has to fit the largest datagram. Otherwise the datagram
  is cut off and its session ends, so lower `max_message_length` to fit it
- A certificate that fails verification ends the handshake without an alert. This means the remote side waits for its
  timeout

## libudp

libdtls is an extension of [libudp](https://github.com/libudp/libudp) and does not open any sockets on its own. This
means that binding, threads and timers all happen in the `SocketManager` of libudp rather than in the handler itself.
The `SecurityHandler` is an event listener of libudp, which decrypts every message before your listeners receive it
and encrypts every message they send. You can learn more by referencing its [documentation](https://docs.rs/libudp).

## libtls

If you need the same over TCP, take a look at [libtls](https://github.com/libev/libtls). It is the TLS extension of
[libev](https://github.com/libev/libev), built the same way as libdtls is for libudp.

## Contributing to libdtls

If you want to contribute to libdtls, make sure to base your branch off of our **master** branch (or a feature-branch)
and create your PR into that **same** branch.

Please follow our [Contributing Guidelines](https://github.com/libudp/libdtls/blob/master/.github/CONTRIBUTING.md).

## Breaking Changes

Due to the nature of libudp and dimpl, the library will regularly introduce breaking changes to allow for a quick
adoption of newer features. We try to keep these breaking changes minimal, but cannot avoid them entirely.

Most breaking changes will result in a **minor** version bump (`0.1.1` to `0.2.0`).
