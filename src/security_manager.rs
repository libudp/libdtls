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

/// Settings of the [`SecurityHandler`](crate::handle::SecurityHandler) of every channel, created with
/// [`DefaultSecurityManagerBuilder`](crate::DefaultSecurityManagerBuilder).
#[derive(Clone, Debug)]
pub struct SecurityManager {
    pub(crate) session_limit: usize,
}

impl SecurityManager {
    /// The maximum number of sessions of a channel, one for each remote address. `0` means no limit.
    pub fn session_limit(&self) -> usize {
        self.session_limit
    }
}
