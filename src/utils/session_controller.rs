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

use crate::entities::Connection;
use crate::events::{SecurityInactiveEvent, SecurityInvalidEvent, SecurityShutdownEvent};
use dimpl::{Config, Dtls};
use libudp::entities::channel::middleman::DatagramChannel;
use libudp::utils::concurrent::{DelayedCompletableFuture, enqueue};
use libudp::{ManagerBase, Message};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

#[derive(Debug, Default)]
pub(crate) struct SessionController {
    pub(crate) sessions: HashMap<SocketAddr, Connection>,
    pub(crate) callbacks: HashSet<SocketAddr>,
    pub(crate) afk_timeout: Option<Duration>,
    buffer: Vec<u8>,
    timeout: Option<Instant>,
}

impl SessionController {
    pub(crate) fn lock(controller: &Mutex<Self>) -> MutexGuard<'_, Self> {
        controller.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn execute<F>(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
        action: F,
    ) -> Option<Instant>
    where
        F: FnOnce(&mut Dtls) -> Result<(), dimpl::Error>,
    {
        let session = self.sessions.get_mut(&address)?;
        let engine = &mut session.engine;
        let result = engine
            .handle_timeout(Instant::now())
            .and_then(|()| action(engine))
            .map_err(invalid)
            .and_then(|()| session.process(channel, address, &mut self.buffer));
        if let Ok(false) = result {
            return Some(session.deadline(self.afk_timeout));
        }
        self.remove(channel, address, result);
        None
    }

    pub(crate) fn pending(&self) -> Option<SocketAddr> {
        self.sessions
            .iter()
            .find(|(_, session)| !session.ready)
            .map(|(address, _)| *address)
    }

    pub(crate) fn remove(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        address: SocketAddr,
        result: io::Result<bool>,
    ) {
        let Some(session) = self.sessions.remove(&address) else {
            return;
        };
        match result {
            Ok(_) => channel.on_generic_event(Box::new(SecurityInactiveEvent::new(address))),
            Err(error) if session.ready => {
                channel.on_generic_event(Box::new(SecurityShutdownEvent::new(address, error)));
            }
            Err(error) => {
                channel.on_generic_event(Box::new(SecurityInvalidEvent::new(address, error)));
            }
        }
        if channel.remote_address().is_some() {
            channel.close();
        }
    }

    pub(crate) fn schedule(
        controller: &Arc<Mutex<Self>>,
        config: &Arc<Config>,
        channel: &DatagramChannel<Message, Message>,
        timeout: Option<Instant>,
    ) {
        let Some(timeout) = timeout else {
            return;
        };
        let delay = timeout.saturating_duration_since(Instant::now());
        let mut state = Self::lock(controller);
        let limit = config
            .handshake_timeout()
            .max(state.afk_timeout.unwrap_or_default());
        if delay > limit || state.timeout.is_some_and(|next| next <= timeout) {
            return;
        }
        let executor = channel.manager().socket_pool().provide();
        let Ok(delay) = executor.delay(delay) else {
            return;
        };
        state.timeout = Some(timeout);
        drop(state);
        Self::submit(controller, config, channel, delay, timeout);
    }

    fn submit(
        controller: &Arc<Mutex<Self>>,
        config: &Arc<Config>,
        channel: &DatagramChannel<Message, Message>,
        delay: DelayedCompletableFuture,
        timeout: Instant,
    ) {
        let (controller, config, mut channel) =
            (Arc::clone(controller), Arc::clone(config), channel.clone());
        let task = async move {
            delay.await;
            let next = Self::lock(&controller).handle_timeout(&mut channel, timeout);
            Self::schedule(&controller, &config, &channel, next);
            channel.thread_channel().flush().ok();
        };
        enqueue(task).ok();
    }

    fn handle_timeout(
        &mut self,
        channel: &mut DatagramChannel<Message, Message>,
        timeout: Instant,
    ) -> Option<Instant> {
        if self.timeout != Some(timeout) {
            return None;
        }
        self.timeout = None;
        let now = Instant::now();
        let afk_timeout = self.afk_timeout;
        let addresses: Vec<SocketAddr> = self
            .sessions
            .iter()
            .filter(|(_, session)| session.deadline(afk_timeout) <= now)
            .map(|(address, _)| *address)
            .collect();
        for address in addresses {
            if self.sessions[&address].is_expired(afk_timeout, now) {
                self.execute(channel, address, Dtls::close);
                let error = io::Error::new(io::ErrorKind::TimedOut, "AFK timeout has been reached");
                self.remove(channel, address, Err(error));
            } else {
                self.execute(channel, address, |_| Ok(()));
            }
        }
        let sessions = self.sessions.values();
        sessions.map(|session| session.deadline(afk_timeout)).min()
    }
}

pub(crate) fn invalid(error: dimpl::Error) -> io::Error {
    match error {
        dimpl::Error::Timeout(_) => io::Error::new(io::ErrorKind::TimedOut, error),
        _ => io::Error::new(io::ErrorKind::InvalidData, error),
    }
}
