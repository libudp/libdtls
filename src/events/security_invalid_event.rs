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

use libudp::events::GenericEvent;
use std::io;
use std::net::SocketAddr;

/// Indicates a failed handshake with a remote address. The session is removed, and on a connected socket the channel
/// is closed and [`on_ready`](libudp::hooks::ListenerAdapter::on_ready) never comes.
#[derive(Debug)]
pub struct SecurityInvalidEvent {
    address: SocketAddr,
    error: io::Error,
}

impl SecurityInvalidEvent {
    pub(crate) fn new(address: SocketAddr, error: io::Error) -> Self {
        Self { address, error }
    }

    /// Returns the address of the remote side.
    pub fn remote_address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the error that describes the failure: [`TimedOut`](io::ErrorKind::TimedOut) when the handshake took
    /// longer than the [`handshake_timeout`](dimpl::Config::handshake_timeout),
    /// [`UnexpectedEof`](io::ErrorKind::UnexpectedEof) when the channel was disconnected, and
    /// [`InvalidData`](io::ErrorKind::InvalidData) when the remote side violated the protocol.
    pub fn error(&self) -> &io::Error {
        &self.error
    }
}

impl GenericEvent for SecurityInvalidEvent {}
