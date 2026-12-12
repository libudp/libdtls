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

use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
use rustls::client::danger::ServerCertVerifier;
use rustls::server::danger::ClientCertVerifier;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

/// Settings of the [`SecurityHandler`](crate::handle::SecurityHandler) of every channel, created with
/// [`DefaultSecurityManagerBuilder`](crate::DefaultSecurityManagerBuilder).
#[derive(Clone)]
pub struct SecurityManager {
    pub(crate) session_limit: usize,
    pub(crate) max_message_length: usize,
    pub(crate) afk_timeout: Option<Duration>,
    pub(crate) issuer_manager: Option<Arc<dyn ServerCertVerifier>>,
    pub(crate) accept_issuer_manager: Option<Arc<dyn ClientCertVerifier>>,
    pub(crate) callback_pool: Option<ScheduledThreadPoolExecutor>,
}

impl SecurityManager {
    /// The maximum number of sessions of a channel, one for each remote address. `0` means no limit.
    pub fn session_limit(&self) -> usize {
        self.session_limit
    }

    /// The maximum length of a message the next listeners can send, in bytes.
    pub fn max_message_length(&self) -> usize {
        self.max_message_length
    }

    /// This value is the AFK timeout of every session, or `None` if disabled.
    pub fn afk_timeout(&self) -> Option<Duration> {
        self.afk_timeout
    }

    /// The issuer manager that verifies the certificate of the server on a connected socket, or `None` if the roots of
    /// the operating system are used.
    pub fn issuer_manager(&self) -> Option<&Arc<dyn ServerCertVerifier>> {
        self.issuer_manager.as_ref()
    }

    /// The issuer manager that verifies the certificates of the clients on a socket that is not connected, or `None` if
    /// they are not verified.
    pub fn accept_issuer_manager(&self) -> Option<&Arc<dyn ClientCertVerifier>> {
        self.accept_issuer_manager.as_ref()
    }

    /// The [`ScheduledThreadPoolExecutor`] that runs the steps of the handshake, or `None` if they run on the thread of
    /// the channel.
    pub fn callback_pool(&self) -> Option<&ScheduledThreadPoolExecutor> {
        self.callback_pool.as_ref()
    }
}

impl fmt::Debug for SecurityManager {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecurityManager")
            .field("session_limit", &self.session_limit)
            .field("max_message_length", &self.max_message_length)
            .field("afk_timeout", &self.afk_timeout)
            .field("issuer_manager", &self.issuer_manager)
            .field("accept_issuer_manager", &self.accept_issuer_manager)
            .field("callback_pool", &self.callback_pool.is_some())
            .finish()
    }
}
