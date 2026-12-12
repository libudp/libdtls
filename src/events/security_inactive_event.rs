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

/// Indicates that a session was closed cleanly with a `close_notify` alert, from the remote address or after a
/// [`SecurityDisconnectEvent`](crate::events::SecurityDisconnectEvent). The session is removed, and on a connected
/// socket the channel is closed after this event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecurityInactiveEvent {
    address: SocketAddr,
}

impl SecurityInactiveEvent {
    pub(crate) fn new(address: SocketAddr) -> Self {
        Self { address }
    }

    /// Returns the address of the remote side.
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl GenericEvent for SecurityInactiveEvent {}
