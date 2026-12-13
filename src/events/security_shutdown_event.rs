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

/// Indicates that the session of a completed handshake with a remote address ended without a `close_notify` alert from
/// the remote side, so the data received may be truncated. Not fired when this side closed the channel first.
#[derive(Debug)]
pub struct SecurityShutdownEvent {
    address: SocketAddr,
    error: io::Error,
}

impl SecurityShutdownEvent {
    pub(crate) fn new(address: SocketAddr, error: io::Error) -> Self {
        Self { address, error }
    }

    /// Returns the address of the remote side.
    pub fn remote_address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the error that describes the failure: [`UnexpectedEof`](io::ErrorKind::UnexpectedEof) when the channel
    /// was disconnected, and [`InvalidData`](io::ErrorKind::InvalidData) when the remote side violated the protocol.
    pub fn error(&self) -> &io::Error {
        &self.error
    }
}

impl GenericEvent for SecurityShutdownEvent {}
