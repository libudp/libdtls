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
use std::net::SocketAddr;

/// Requests the handler to close the session of a remote address with a `close_notify` alert.
///
/// Send it with [`send_event`](libudp::entities::channel::middleman::DatagramChannel::send_event). The session is
/// removed, which fires a [`SecurityInactiveEvent`](crate::events::SecurityInactiveEvent), and on a connected socket
/// the channel is closed after it. The other sessions of the channel are not affected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityDisconnectEvent {
    address: SocketAddr,
}

impl SecurityDisconnectEvent {
    /// Creates a new event for the session of the specified remote address.
    pub fn new(address: SocketAddr) -> Self {
        Self { address }
    }

    /// Returns the address of the remote side.
    pub fn remote_address(&self) -> SocketAddr {
        self.address
    }
}

impl GenericEvent for SecurityDisconnectEvent {}
