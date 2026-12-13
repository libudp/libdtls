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

use dimpl::{KeyingMaterial, ProtocolVersion, SrtpProfile};
use libudp::events::GenericEvent;
use std::net::SocketAddr;
use std::sync::Arc;

/// Indicates a completed handshake with a remote address, with the parameters of the session. On a connected socket
/// it is fired right before [`on_ready`](libudp::hooks::ListenerAdapter::on_ready) of the next listeners.
#[derive(Clone, Debug)]
pub struct SecurityReadyEvent {
    address: SocketAddr,
    protocol: ProtocolVersion,
    secret_data: Option<Arc<KeyingMaterial>>,
    srtp_profile: Option<SrtpProfile>,
}

impl SecurityReadyEvent {
    pub(crate) fn new(
        address: SocketAddr,
        protocol: ProtocolVersion,
        secret_data: Option<(Arc<KeyingMaterial>, SrtpProfile)>,
    ) -> Self {
        let (secret_data, srtp_profile) = secret_data.unzip();
        Self {
            address,
            protocol,
            secret_data,
            srtp_profile,
        }
    }

    /// Returns the address of the remote side.
    pub fn remote_address(&self) -> SocketAddr {
        self.address
    }

    /// Returns the version of the protocol in use, DTLS 1.2 or 1.3.
    pub fn protocol(&self) -> ProtocolVersion {
        self.protocol
    }

    /// Returns the secret key derived from the session for SRTP ([RFC 5764](https://www.rfc-editor.org/rfc/rfc5764)),
    /// which both sides get the same, or `None` if the remote side did not offer SRTP.
    pub fn secret_data(&self) -> Option<&[u8]> {
        self.secret_data.as_deref().map(|data| &**data)
    }

    /// Returns the SRTP protection profile chosen with the [`secret_data`](SecurityReadyEvent::secret_data), or
    /// `None` if the remote side did not offer SRTP.
    pub fn srtp_profile(&self) -> Option<SrtpProfile> {
        self.srtp_profile
    }
}

impl GenericEvent for SecurityReadyEvent {}
