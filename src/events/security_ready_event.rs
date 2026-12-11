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

use dimpl::ProtocolVersion;
use libudp::events::GenericEvent;
use std::net::SocketAddr;

/// Indicates a completed handshake with a remote address, with the parameters of the session. On a connected socket
/// it is fired right before [`on_ready`](libudp::hooks::ListenerAdapter::on_ready) of the next listeners.
#[derive(Clone, Debug)]
pub struct SecurityReadyEvent {
    address: SocketAddr,
    protocol: ProtocolVersion,
}

impl SecurityReadyEvent {
    pub(crate) fn new(address: SocketAddr, protocol: ProtocolVersion) -> Self {
        Self { address, protocol }
    }

    /// Returns the address of the remote side.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the version of the protocol in use, DTLS 1.2 or 1.3.
    pub fn protocol(&self) -> ProtocolVersion {
        self.protocol
    }
}

impl GenericEvent for SecurityReadyEvent {}
