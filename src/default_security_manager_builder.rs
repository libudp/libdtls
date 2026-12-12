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

use crate::SecurityManager;
use libudp::utils::concurrent::ScheduledThreadPoolExecutor;
use rustls::client::danger::ServerCertVerifier;
use rustls::server::danger::ClientCertVerifier;
use std::sync::Arc;
use std::time::Duration;

const MAX_PLAINTEXT_LENGTH: usize = 1 << 14;

/// Used to create a new [`SecurityManager`] instance, which is shared by the
/// [`SecurityHandler`](crate::handle::SecurityHandler) of every channel.
///
/// ```
/// use libudp_dtls::DefaultSecurityManagerBuilder;
///
/// let manager = DefaultSecurityManagerBuilder::new()
///     .set_session_limit(256)
///     .build();
/// ```
#[derive(Clone, Debug)]
pub struct DefaultSecurityManagerBuilder {
    manager: SecurityManager,
}

impl Default for DefaultSecurityManagerBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl DefaultSecurityManagerBuilder {
    /// Creates a [`DefaultSecurityManagerBuilder`] with recommended default settings.
    ///
    /// Note that these defaults can potentially change in the future.
    pub fn new() -> Self {
        Self {
            manager: SecurityManager {
                session_limit: 1024,
                max_message_length: MAX_PLAINTEXT_LENGTH,
                afk_timeout: None,
                issuer_manager: None,
                accept_issuer_manager: None,
                callback_pool: None,
            },
        }
    }

    /// Sets the issuer manager that verifies the certificate of the server on a connected socket, against the endpoint
    /// of the [`SecurityHandler`](crate::handle::SecurityHandler). A server that sends no certificate fails the
    /// handshake.
    ///
    /// Default: the roots of the system, with
    /// [`Verifier`](rustls_platform_verifier::Verifier)
    pub fn set_issuer_manager(mut self, manager: Arc<dyn ServerCertVerifier>) -> Self {
        self.manager.issuer_manager = Some(manager);
        self
    }

    /// Sets the issuer manager that verifies the certificates of the clients on a socket that is not connected. A
    /// client that sends no certificate fails the handshake, unless the issuer manager allows it with
    /// [`client_auth_mandatory`](ClientCertVerifier::client_auth_mandatory).
    ///
    /// Without an issuer manager the client certificates are not verified, even when the engine configuration requires them
    /// with [`require_client_certificate`](dimpl::Config::require_client_certificate).
    ///
    /// Default: `None`
    pub fn set_accept_issuer_manager(mut self, manager: Arc<dyn ClientCertVerifier>) -> Self {
        self.manager.accept_issuer_manager = Some(manager);
        self
    }

    /// Sets the maximum number of sessions of a channel, one for each remote address. Once the limit is reached, a new
    /// address replaces a session whose handshake is not complete, which fires a
    /// [`SecurityInvalidEvent`](crate::events::SecurityInvalidEvent). If every handshake is complete, the messages of
    /// new addresses are dropped without a reply. `0` means no limit.
    ///
    /// Default: `1024`
    pub fn set_session_limit(mut self, limit: usize) -> Self {
        self.manager.session_limit = limit;
        self
    }

    /// Sets the maximum length of a message the next listeners can send, in bytes. A longer message fails with
    /// [`InvalidInput`](std::io::ErrorKind::InvalidInput). Set it to fit the
    /// [`buffer_size`](libudp::DefaultSocketManagerBuilder::set_buffer_size) of the remote side, so its datagrams are not
    /// cut off.
    ///
    /// Default: `16384`, the largest record DTLS allows
    ///
    /// # Panics
    ///
    /// If the length is more than `16384`.
    pub fn set_max_message_length(mut self, length: usize) -> Self {
        assert!(
            length <= MAX_PLAINTEXT_LENGTH,
            "length must be at most {MAX_PLAINTEXT_LENGTH}"
        );
        self.manager.max_message_length = length;
        self
    }

    /// Sets the AFK timeout of every session.
    ///
    /// A session whose handshake is complete and that receives nothing for this long sends a `close_notify` alert
    /// and ends with a [`SecurityShutdownEvent`](crate::events::SecurityShutdownEvent) of
    /// [`TimedOut`](std::io::ErrorKind::TimedOut).
    ///
    /// Default: `None` (disabled)
    pub fn set_afk_timeout(mut self, afk_timeout: Duration) -> Self {
        self.manager.afk_timeout = Some(afk_timeout);
        self
    }

    /// Sets the [`ScheduledThreadPoolExecutor`] that runs the steps of the handshake which might block, like signing
    /// with a key kept in a hardware security module or a key management service. Use a separate pool, not the
    /// [`socket_pool`](libudp::SocketManager::socket_pool), so the channels of the socket are not blocked.
    ///
    /// Datagrams of a remote address that are received while its step runs are dropped, and the remote side sends
    /// them again. With a key in memory this only makes the handshake slower.
    ///
    /// Default: `None`, the handshake runs on the thread of the channel
    pub fn set_callback_pool(mut self, pool: ScheduledThreadPoolExecutor) -> Self {
        self.manager.callback_pool = Some(pool);
        self
    }

    /// Builds a new [`SecurityManager`] instance with the settings of this builder.
    pub fn build(&self) -> Arc<SecurityManager> {
        Arc::new(self.manager.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build() {
        let manager = DefaultSecurityManagerBuilder::new().build();
        assert_eq!(manager.session_limit(), 1024);
        assert_eq!(manager.max_message_length(), 1 << 14);
        assert!(manager.afk_timeout().is_none());
        assert!(manager.issuer_manager().is_none());
        assert!(manager.accept_issuer_manager().is_none());
        assert!(manager.callback_pool().is_none());

        let manager = DefaultSecurityManagerBuilder::new()
            .set_session_limit(0)
            .set_max_message_length(100)
            .set_afk_timeout(Duration::from_secs(5))
            .build();
        assert_eq!(manager.session_limit(), 0);
        assert_eq!(manager.max_message_length(), 100);
        assert_eq!(manager.afk_timeout(), Some(Duration::from_secs(5)));
    }

    #[test]
    #[should_panic(expected = "length must be at most 16384")]
    fn max_message_length() {
        DefaultSecurityManagerBuilder::new().set_max_message_length((1 << 14) + 1);
    }
}
