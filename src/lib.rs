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

//! A series of tools for libudp to assist in DTLS layer.

mod default_security_manager_builder;
mod entities;
/// The events that the handler fires to the next listeners of the channel.
pub mod events;
/// The handler that encrypts a channel.
pub mod handle;
mod managers;
mod security_manager;
mod utils;

pub use default_security_manager_builder::DefaultSecurityManagerBuilder;
pub use security_manager::SecurityManager;

pub use rustls_platform_verifier;
