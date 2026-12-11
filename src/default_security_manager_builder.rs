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
use std::sync::Arc;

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
            },
        }
    }

    /// Sets the maximum number of sessions of a channel, one for each remote address. Once the limit is reached, the
    /// messages of new addresses are dropped without a reply. `0` means no limit.
    ///
    /// Default: `1024`
    pub fn set_session_limit(mut self, limit: usize) -> Self {
        self.manager.session_limit = limit;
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

        let manager = DefaultSecurityManagerBuilder::new()
            .set_session_limit(0)
            .build();
        assert_eq!(manager.session_limit(), 0);
    }
}
