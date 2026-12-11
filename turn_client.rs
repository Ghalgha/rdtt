use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock, Weak};
use std::thread;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use rand::RngCore;

use crate::dispatcher::PacketConn;
use crate::turn_stun::{
    self, Message, ATTR_DATA, ATTR_ERROR_CODE, ATTR_LIFETIME,
    ATTR_NONCE, ATTR_REALM, ATTR_REQUESTED_ADDRESS_FAMILY, ATTR_REQUESTED_TRANSPORT,
    ATTR_USERNAME, ATTR_XOR_PEER_ADDRESS, ATTR_XOR_RELAYED_ADDRESS,
    CLASS_ERROR, CLASS_INDICATION, CLASS_REQUEST, METHOD_ALLOCATE, METHOD_BINDING,
    METHOD_CHANNEL_BIND, METHOD_CREATE_PERMISSION, METHOD_DATA, METHOD_REFRESH, METHOD_SEND,
    StunError,
};
use crate::turn_transaction::{Transaction, TransactionConfig, TransactionMap, TransactionResult};
use tokio_util::sync::CancellationToken;

const DEFAULT_RTO: Duration = Duration::from_millis(200);
const MAX_RETRANSMISSIONS: usize = 7;
const MAX_RETRY_ATTEMPTS: usize = 3;
const DEFAULT_PERMISSION_REFRESH: Duration = Duration::from_secs(120);
const DEFAULT_BINDING_REFRESH: Duration = Duration::from_secs(300);
const DEFAULT_BINDING_CHECK: Duration = Duration::from_secs(30);
const MIN_CHANNEL_NUMBER: u16 = 0x4000;
const MAX_CHANNEL_NUMBER: u16 = 0x7fff;

#[derive(Debug)]
pub enum TurnError {
    Io(std::io::Error),
    Stun(StunError),
    Protocol(String),
    Transaction(String),
    AlreadyAllocated,
    Closed,
    InvalidPeerAddress,
    ReadTimeout,
}

impl std::fmt::Display for TurnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{self:?}") }
}
impl std::error::Error for TurnError {}
impl From<std::io::Error> for TurnError { fn from(value: std::io::Error) -> Self { Self::Io(value) } }
impl From<StunError> for TurnError { fn from(value: StunError) -> Self { Self::Stun(value) } }

#[derive(Clone)]
pub struct TurnClientConfig {
    pub server_addr: SocketAddr,
    pub username: String,
    pub password: String,
    pub requested_address_family: Option<u8>,
    pub rto: Duration,
}

impl TurnClientConfig {
    pub fn new(server_addr: SocketAddr, username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            server_addr,
            username: username.into(),
            password: password.into(),
            requested_address_family: None,
            rto: DEFAULT_RTO,
        }
    }
}

pub struct TurnClient {
    conn: Arc<dyn PacketConn>,
    config: TurnClientConfig,
    transactions: TransactionMap,
    transaction_lock: Mutex<()>,
    listening: AtomicBool,
    allocation_lock: Mutex<()>,
    relay: RwLock<Option<Weak<TurnRelayInner>>>,
}

impl TurnClient {
    pub fn new(conn: Arc<dyn PacketConn>, config: TurnClientConfig) -> Arc<Self> {
        Arc::new(Self {
            conn,
            config,
            transactions: TransactionMap::new(),
            transaction_lock: Mutex::new(()),
            listening: AtomicBool::new(false),
            allocation_lock: Mutex::new(()),
            relay: RwLock::new(None),
        })
    }

    pub fn listen(self: &Arc<Self>) -> Result<(), TurnError> {
        if self.listening.swap(true, Ordering::AcqRel) {
            return Err(TurnError::Protocol("TURN client is already listening".into()));
        }
        let client = Arc::clone(self);
        thread::spawn(move || {
            let mut buffer = vec![0u8; u16::MAX as usize];
            loop {
                if !client.listening.load(Ordering::Acquire) {
                    break;
                }
                let (size, from) = match client.conn.recv_from(&mut buffer) {
                    Ok(value) => value,
                    Err(error) if matches!(error.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        continue;
                    }
                    Err(_) => {
                        client.listening.store(false, Ordering::Release);
                        break;
                    }
                };
                if client.handle_inbound(&buffer[..size], from).is_err() {
                    client.listening.store(false, Ordering::Release);
                    break;
                }
            }
        });
        Ok(())
    }

    pub fn close(&self) {
        self.listening.store(false, Ordering::Release);
        let _transaction_guard = self.transaction_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.transactions.close_and_delete_all();
    }

    pub fn send_binding_request(self: &Arc<Self>) -> Result<SocketAddr, TurnError> {
        let message = self.new_message(METHOD_BINDING, CLASS_REQUEST)?;
        let result = self.perform_transaction(message, false)?;
        let response = Message::decode(result.message.as_deref().ok_or_else(|| TurnError::Transaction("missing STUN response".into()))?)?;
        let mapped = turn_stun::decode_xor_address(response.get(turn_stun::ATTR_XOR_MAPPED_ADDRESS)?, &response.transaction_id)?;
        Ok(mapped)
    }

    fn new_message(&self, method: u16, class: u8) -> Result<Message, TurnError> {
        let mut transaction_id = [0u8; 12];
        rand::rngs::OsRng.try_fill_bytes(&mut transaction_id)
            .map_err(|e| TurnError::Protocol(format!("transaction ID generation: {e}")))?;
        Ok(Message::new(method, class, transaction_id))
    }

    fn transaction_key(id: &[u8; 12]) -> String { BASE64.encode(id) }

    fn retransmission_callback(self: &Arc<Self>) -> Arc<dyn Fn(String, usize) + Send + Sync> {
        let weak = Arc::downgrade(self);
        Arc::new(move |key, retries| {
            if let Some(client) = weak.upgrade() {
                client.on_retransmission_timeout(&key, retries);
            }
        })
    }

    fn perform_transaction(
        self: &Arc<Self>,
        message: Message,
        ignore_result: bool,
    ) -> Result<TransactionResult, TurnError> {
        self.perform_transaction_until_cancelled(message, ignore_result, None, None)
    }

    fn perform_transaction_until(
        self: &Arc<Self>,
        message: Message,
        ignore_result: bool,
        deadline: Option<Instant>,
    ) -> Result<TransactionResult, TurnError> {
        self.perform_transaction_until_cancelled(message, ignore_result, deadline, None)
    }

    fn perform_transaction_until_cancelled(
        self: &Arc<Self>,
        message: Message,
        ignore_result: bool,
        deadline: Option<Instant>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<TransactionResult, TurnError> {
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(TurnError::Transaction("context canceled".into()));
        }
        let raw = message.encode()?;
        let key = Self::transaction_key(&message.transaction_id);
        let transaction = Transaction::new(TransactionConfig {
            key: key.clone(),
            raw: raw.clone(),
            to: self.config.server_addr,
            interval: if self.config.rto.is_zero() { DEFAULT_RTO } else { self.config.rto },
            ignore_result,
        });
        self.transactions.insert(key.clone(), Arc::clone(&transaction));
        if deadline.is_some_and(|end| Instant::now() >= end) {
            self.transactions.delete(&key);
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
        }
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            self.transactions.delete(&key);
            return Err(TurnError::Transaction("context canceled".into()));
        }
        if let Err(error) = self.conn.send_to(&raw, self.config.server_addr) {
            self.transactions.delete(&key);
            return Err(TurnError::Io(error));
        }
        transaction.start_retransmission_timer(self.retransmission_callback());
        if ignore_result {
            return Ok(TransactionResult { message: None, from: None, retries: 0, error: None });
        }
        let result = transaction.wait_for_result_until_cancelled(deadline, cancellation);
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            transaction.stop_retransmission_timer();
            self.transactions.delete(&key);
            return Err(TurnError::Transaction("context canceled".into()));
        }
        if deadline.is_some_and(|end| Instant::now() >= end) {
            transaction.stop_retransmission_timer();
            self.transactions.delete(&key);
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
        }
        if let Some(error) = result.error.as_ref() {
            transaction.stop_retransmission_timer();
            self.transactions.delete(&key);
            return Err(TurnError::Transaction(error.clone()));
        }
        Ok(result)
    }

    fn on_retransmission_timeout(self: &Arc<Self>, key: &str, retries: usize) {
        let _transaction_guard = self.transaction_lock.lock().unwrap_or_else(|e| e.into_inner());
        let Some(transaction) = self.transactions.find(key) else { return; };
        if retries >= MAX_RETRANSMISSIONS {
            self.transactions.delete(key);
            transaction.write_result(TransactionResult {
                message: None,
                from: None,
                retries,
                error: Some(format!("all retransmissions failed for transaction {key}")),
            });
            return;
        }
        if let Err(error) = self.conn.send_to(&transaction.raw, transaction.to) {
            self.transactions.delete(key);
            transaction.write_result(TransactionResult {
                message: None,
                from: None,
                retries,
                error: Some(format!("failed to retransmit transaction {key}: {error}")),
            });
            return;
        }
        transaction.start_retransmission_timer(self.retransmission_callback());
    }

    pub fn handle_inbound(&self, data: &[u8], from: SocketAddr) -> Result<bool, TurnError> {
        if turn_stun::is_stun_message(data) {
            let message = Message::decode(data)?;
            if message.class == CLASS_REQUEST {
                return Err(TurnError::Protocol("unexpected STUN request".into()));
            }
            if message.class == CLASS_INDICATION {
                if message.method == METHOD_DATA {
                    let peer = turn_stun::decode_xor_address(message.get(ATTR_XOR_PEER_ADDRESS)?, &message.transaction_id)?;
                    let payload = message.get(ATTR_DATA)?;
                    self.deliver_to_relay(payload, peer);
                }
                return Ok(true);
            }
            let key = Self::transaction_key(&message.transaction_id);
            let transaction = {
                let _transaction_guard = self.transaction_lock.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(transaction) = self.transactions.find(&key) {
                    transaction.stop_retransmission_timer();
                    self.transactions.delete(&key);
                    Some(transaction)
                } else {
                    None
                }
            };
            if let Some(transaction) = transaction {
                transaction.write_result(TransactionResult {
                    message: Some(data.to_vec()),
                    from: Some(from),
                    retries: transaction.retries(),
                    error: None,
                });
            }
            return Ok(true);
        }
        if data.len() >= 4 {
            let channel = u16::from_be_bytes([data[0], data[1]]);
            if (MIN_CHANNEL_NUMBER..=MAX_CHANNEL_NUMBER).contains(&channel) {
                let size = u16::from_be_bytes([data[2], data[3]]) as usize;
                if data.len() < 4 + size { return Err(TurnError::Protocol("incomplete ChannelData frame".into())); }
                if let Some(inner) = self.relay.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(Weak::upgrade) {
                    if let Some(peer) = inner.peer_for_channel(channel) {
                        inner.deliver(&data[4..4 + size], peer);
                    } else {
                        return Err(TurnError::Protocol(format!("ChannelBind not found for channel {channel}")));
                    }
                }
                return Ok(true);
            }
        }
        if from == self.config.server_addr {
            return Err(TurnError::Protocol("non-STUN packet received from TURN server".into()));
        }
        Ok(false)
    }

    fn deliver_to_relay(&self, data: &[u8], peer: SocketAddr) {
        if let Some(inner) = self.relay.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(Weak::upgrade) {
            inner.deliver(data, peer);
        }
    }

    pub fn allocate_udp(self: &Arc<Self>) -> Result<TurnRelay, TurnError> {
        self.allocate_udp_until(None, None)
    }

    pub fn allocate_udp_with_timeout(
        self: &Arc<Self>,
        cancellation: &CancellationToken,
        timeout: Duration,
    ) -> Result<TurnRelay, TurnError> {
        self.allocate_udp_until(Some(Instant::now() + timeout), Some(cancellation))
    }

    fn allocate_udp_until(
        self: &Arc<Self>,
        deadline: Option<Instant>,
        cancellation: Option<&CancellationToken>,
    ) -> Result<TurnRelay, TurnError> {
        let _allocation_guard = self.allocation_lock.lock().unwrap_or_else(|e| e.into_inner());
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(TurnError::Transaction("context canceled".into()));
        }
        if self.relay.read().unwrap_or_else(|e| e.into_inner()).as_ref().and_then(Weak::upgrade).is_some() {
            return Err(TurnError::AlreadyAllocated);
        }
        let mut anonymous = self.new_message(METHOD_ALLOCATE, CLASS_REQUEST)?;
        anonymous.add(ATTR_REQUESTED_TRANSPORT, turn_stun::requested_transport(17));
        if let Some(family) = self.config.requested_address_family {
            if family != 1 && family != 2 {
                return Err(TurnError::Protocol(format!("invalid RequestedAddressFamily {family}")));
            }
            anonymous.add(ATTR_REQUESTED_ADDRESS_FAMILY, turn_stun::requested_address_family(family == 2));
        }
        anonymous.add_fingerprint()?;
        let first = self.perform_transaction_until_cancelled(anonymous, false, deadline, cancellation)?;
        let first_response = Message::decode(first.message.as_deref().ok_or_else(|| TurnError::Transaction("missing anonymous Allocate response".into()))?)?;
        let nonce = first_response.get_string(ATTR_NONCE)?;
        let realm = first_response.get_string(ATTR_REALM)?;

        let mut authenticated = self.new_message(METHOD_ALLOCATE, CLASS_REQUEST)?;
        authenticated.add(ATTR_REQUESTED_TRANSPORT, turn_stun::requested_transport(17));
        authenticated.add_text(ATTR_USERNAME, &self.config.username)?;
        authenticated.add_text(ATTR_REALM, &realm)?;
        authenticated.add_text(ATTR_NONCE, &nonce)?;
        authenticated.add_long_term_integrity(&self.config.username, &realm, &self.config.password)?;
        if let Some(family) = self.config.requested_address_family {
            authenticated.add(ATTR_REQUESTED_ADDRESS_FAMILY, turn_stun::requested_address_family(family == 2));
        }
        authenticated.add_fingerprint()?;
        let result = self.perform_transaction_until_cancelled(authenticated, false, deadline, cancellation)?;
        let response = Message::decode(result.message.as_deref().ok_or_else(|| TurnError::Transaction("missing authenticated Allocate response".into()))?)?;
        if response.class == CLASS_ERROR {
            let (code, reason) = turn_stun::decode_error_code(response.get(ATTR_ERROR_CODE)?)?;
            return Err(TurnError::Protocol(format!("TURN Allocate error {code}: {reason}")));
        }
        let relayed_addr = turn_stun::decode_xor_address(response.get(ATTR_XOR_RELAYED_ADDRESS)?, &response.transaction_id)?;
        let lifetime = Duration::from_secs(response.get_u32(ATTR_LIFETIME)? as u64);
        let inner = Arc::new(TurnRelayInner::new(
            Arc::downgrade(self),
            self.config.server_addr,
            relayed_addr,
            self.config.username.clone(),
            self.config.password.clone(),
            realm,
            nonce,
            lifetime,
        ));
        if cancellation.is_some_and(|token| token.is_cancelled()) {
            return Err(TurnError::Transaction("context canceled".into()));
        }
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN Allocate deadline exceeded")));
        }
        *self.relay.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::downgrade(&inner));
        inner.start_refresh_timers();
        Ok(TurnRelay { inner })
    }
}

struct Permission {
    addr: SocketAddr,
    permitted: AtomicBool,
    lock: Mutex<()>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BindingState { Idle, Request, Unknown, ReadyUnknown, Ready, Refresh, Failed }

struct Binding {
    number: u16,
    peer: SocketAddr,
    state: Mutex<BindingState>,
    refreshed_at: Mutex<Instant>,
    bind_lock: Mutex<()>,
}

struct BindingManager {
    by_peer: HashMap<SocketAddr, Arc<Binding>>,
    by_number: HashMap<u16, Arc<Binding>>,
    next: u16,
}

impl BindingManager {
    fn new() -> Self {
        Self { by_peer: HashMap::new(), by_number: HashMap::new(), next: MIN_CHANNEL_NUMBER }
    }

    fn create(&mut self, peer: SocketAddr) -> Arc<Binding> {
        let number = self.next;
        self.next = if self.next == MAX_CHANNEL_NUMBER { MIN_CHANNEL_NUMBER } else { self.next + 1 };
        let binding = Arc::new(Binding {
            number,
            peer,
            state: Mutex::new(BindingState::Idle),
            refreshed_at: Mutex::new(Instant::now()),
            bind_lock: Mutex::new(()),
        });
        self.by_peer.insert(peer, Arc::clone(&binding));
        self.by_number.insert(number, Arc::clone(&binding));
        binding
    }

    fn by_peer(&mut self, peer: SocketAddr) -> Arc<Binding> {
        match self.by_peer.get(&peer).cloned() {
            Some(binding) => binding,
            None => self.create(peer),
        }
    }
}

struct ReadState {
    queue: VecDeque<(Vec<u8>, SocketAddr)>,
    deadline: Option<Instant>,
}

struct TurnRelayInner {
    client: Weak<TurnClient>,
    server_addr: SocketAddr,
    relayed_addr: SocketAddr,
    username: String,
    password: String,
    realm: String,
    nonce: Mutex<String>,
    lifetime: Mutex<Duration>,
    permissions: Mutex<HashMap<IpAddr, Arc<Permission>>>,
    bindings: Mutex<BindingManager>,
    read_state: Mutex<ReadState>,
    write_deadline: Mutex<Option<Instant>>,
    read_ready: Condvar,
    timer_stop: Arc<(Mutex<bool>, Condvar)>,
    closed: AtomicBool,
}

impl TurnRelayInner {
    fn new(client: Weak<TurnClient>, server_addr: SocketAddr, relayed_addr: SocketAddr,
        username: String, password: String, realm: String, nonce: String, lifetime: Duration) -> Self {
        Self {
            client, server_addr, relayed_addr, username, password, realm,
            nonce: Mutex::new(nonce), lifetime: Mutex::new(lifetime),
            permissions: Mutex::new(HashMap::new()), bindings: Mutex::new(BindingManager::new()),
            read_state: Mutex::new(ReadState { queue: VecDeque::with_capacity(1024), deadline: None }),
            write_deadline: Mutex::new(None),
            read_ready: Condvar::new(),
            timer_stop: Arc::new((Mutex::new(false), Condvar::new())),
            closed: AtomicBool::new(false),
        }
    }

    fn client(&self) -> Result<Arc<TurnClient>, TurnError> {
        self.client.upgrade().ok_or(TurnError::Closed)
    }

    fn deliver(&self, data: &[u8], peer: SocketAddr) {
        let mut state = self.read_state.lock().unwrap_or_else(|e| e.into_inner());
        if state.queue.len() < 1024 {
            state.queue.push_back((data.to_vec(), peer));
            self.read_ready.notify_one();
        }
    }

    fn peer_for_channel(&self, channel: u16) -> Option<SocketAddr> {
        self.bindings.lock().unwrap_or_else(|e| e.into_inner()).by_number.get(&channel).map(|b| b.peer)
    }

    fn append_authentication(&self, message: &mut Message) -> Result<(), TurnError> {
        let nonce = self.nonce.lock().unwrap_or_else(|e| e.into_inner()).clone();
        message.add_text(ATTR_USERNAME, &self.username)?;
        message.add_text(ATTR_REALM, &self.realm)?;
        message.add_text(ATTR_NONCE, &nonce)?;
        message.add_long_term_integrity(&self.username, &self.realm, &self.password)?;
        Ok(())
    }

    fn update_nonce(&self, response: &Message) {
        if let Ok(nonce) = response.get_string(ATTR_NONCE) {
            *self.nonce.lock().unwrap_or_else(|e| e.into_inner()) = nonce;
        }
    }

    fn create_permissions(&self, peers: &[SocketAddr]) -> Result<(), TurnError> {
        self.create_permissions_until(peers, None)
    }

    fn create_permissions_until(&self, peers: &[SocketAddr], deadline: Option<Instant>) -> Result<(), TurnError> {
        if peers.is_empty() { return Ok(()); }
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
        }
        let client = self.client()?;
        let mut message = client.new_message(METHOD_CREATE_PERMISSION, CLASS_REQUEST)?;
        for peer in peers {
            message.add(turn_stun::ATTR_XOR_PEER_ADDRESS, turn_stun::encode_xor_address(*peer, &message.transaction_id));
        }
        self.append_authentication(&mut message)?;
        message.add_fingerprint()?;
        let result = self.client()?.perform_transaction_until(message, false, deadline)?;
        let response = Message::decode(result.message.as_deref().ok_or_else(|| TurnError::Transaction("missing CreatePermission response".into()))?)?;
        if response.class == CLASS_ERROR {
            let (code, reason) = turn_stun::decode_error_code(response.get(ATTR_ERROR_CODE)?)?;
            if code == 438 {
                self.update_nonce(&response);
                return Err(TurnError::Protocol("STALE_NONCE".into()));
            }
            return Err(TurnError::Protocol(format!("CreatePermission error {code}: {reason}")));
        }
        Ok(())
    }

    fn bind(&self, binding: &Arc<Binding>) -> Result<(), TurnError> {
        let mut last_stale = false;
        for _ in 0..MAX_RETRY_ATTEMPTS {
            let client = self.client()?;
            let mut message = client.new_message(METHOD_CHANNEL_BIND, CLASS_REQUEST)?;
            message.add(turn_stun::ATTR_XOR_PEER_ADDRESS, turn_stun::encode_xor_address(binding.peer, &message.transaction_id));
            message.add(turn_stun::ATTR_CHANNEL_NUMBER, turn_stun::channel_number(binding.number));
            self.append_authentication(&mut message)?;
            message.add_fingerprint()?;
            let result = self.client()?.perform_transaction(message, false)
                .map_err(|error| TurnError::Transaction(error.to_string()))?;
            let response = Message::decode(result.message.as_deref().ok_or_else(|| TurnError::Transaction("missing ChannelBind response".into()))?)?;
            if response.class == CLASS_ERROR {
                let (code, reason) = turn_stun::decode_error_code(response.get(ATTR_ERROR_CODE)?)?;
                if code == 438 {
                    self.update_nonce(&response);
                    last_stale = true;
                    continue;
                }
                return Err(TurnError::Protocol(format!("ChannelBind error {code}: {reason}")));
            }
            return Ok(());
        }
        if last_stale { Err(TurnError::Protocol("STALE_NONCE".into())) }
        else { Err(TurnError::Protocol("ChannelBind retries exhausted".into())) }
    }

    fn maybe_bind(self: &Arc<Self>, binding: Arc<Binding>) {
        let start_state = {
            let mut state = binding.state.lock().unwrap_or_else(|e| e.into_inner());
            let previous = *state;
            let should_bind = match previous {
                BindingState::Idle | BindingState::Unknown => { *state = BindingState::Request; true }
                BindingState::ReadyUnknown => { *state = BindingState::Refresh; true }
                BindingState::Ready if binding.refreshed_at.lock().unwrap_or_else(|e| e.into_inner()).elapsed() > DEFAULT_BINDING_REFRESH => {
                    *state = BindingState::Refresh; true
                }
                _ => false,
            };
            if should_bind { Some(previous) } else { None }
        };
        let Some(start_state) = start_state else { return; };
        let inner = Arc::clone(self);
        thread::spawn(move || {
            let _guard = binding.bind_lock.lock().unwrap_or_else(|e| e.into_inner());
            match inner.bind(&binding) {
                Ok(()) => {
                    *binding.refreshed_at.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
                    *binding.state.lock().unwrap_or_else(|e| e.into_inner()) = BindingState::Ready;
                }
                Err(error) => {
                    let mut state = binding.state.lock().unwrap_or_else(|e| e.into_inner());
                    if start_state == BindingState::Ready || start_state == BindingState::ReadyUnknown {
                        if error.to_string().contains("ChannelBind error 400") {
                            *state = BindingState::Ready;
                            return;
                        }
                        if matches!(&error, TurnError::Transaction(_)) {
                            *state = BindingState::ReadyUnknown;
                            return;
                        }
                    }
                    *state = if matches!(error, TurnError::Transaction(_)) { BindingState::Unknown } else { BindingState::Failed };
                    if error.to_string().contains("ChannelBind error 400") && start_state != BindingState::Ready && start_state != BindingState::ReadyUnknown {
                        let _ = inner.close();
                    }
                }
            }
        });
    }

    fn refresh_allocation(&self, lifetime: Duration, ignore_result: bool) -> Result<(), TurnError> {
        let client = self.client()?;
        let mut message = client.new_message(METHOD_REFRESH, CLASS_REQUEST)?;
        message.add_u32(ATTR_LIFETIME, lifetime.as_secs().min(u32::MAX as u64) as u32);
        self.append_authentication(&mut message)?;
        message.add_fingerprint()?;
        let result = self.client()?.perform_transaction(message, ignore_result)?;
        if ignore_result { return Ok(()); }
        let response = Message::decode(result.message.as_deref().ok_or_else(|| TurnError::Transaction("missing Refresh response".into()))?)?;
        if response.class == CLASS_ERROR {
            let (code, reason) = turn_stun::decode_error_code(response.get(ATTR_ERROR_CODE)?)?;
            if code == 438 {
                self.update_nonce(&response);
                return Err(TurnError::Protocol("STALE_NONCE".into()));
            }
            return Err(TurnError::Protocol(format!("Refresh error {code}: {reason}")));
        }
        *self.lifetime.lock().unwrap_or_else(|e| e.into_inner()) = Duration::from_secs(response.get_u32(ATTR_LIFETIME)? as u64);
        Ok(())
    }

    fn refresh_with_retries(&self, lifetime: Duration, ignore_result: bool) -> Result<(), TurnError> {
        let mut result = None;
        for _ in 0..MAX_RETRY_ATTEMPTS {
            match self.refresh_allocation(lifetime, ignore_result) {
                Err(error) if error.to_string().contains("STALE_NONCE") => result = Some(error),
                other => return other,
            }
        }
        Err(result.unwrap_or_else(|| TurnError::Protocol("Refresh retries exhausted".into())))
    }

    fn refresh_permissions(&self) -> Result<(), TurnError> {
        let peers: Vec<SocketAddr> = self.permissions.lock().unwrap_or_else(|e| e.into_inner())
            .values().map(|permission| permission.addr).collect();
        if peers.is_empty() { return Ok(()); }
        let mut result = Ok(());
        for _ in 0..MAX_RETRY_ATTEMPTS {
            result = self.create_permissions(&peers);
            if !result.as_ref().err().is_some_and(|error| error.to_string().contains("STALE_NONCE")) {
                break;
            }
        }
        result
    }

    fn wait_for_timer(stop: &Arc<(Mutex<bool>, Condvar)>, interval: Duration) -> bool {
        let (stopped, changed) = &**stop;
        let stopped = stopped.lock().unwrap_or_else(|e| e.into_inner());
        if *stopped {
            return false;
        }
        let (stopped, result) = changed
            .wait_timeout_while(stopped, interval, |stopped| !*stopped)
            .unwrap_or_else(|e| e.into_inner());
        !*stopped && result.timed_out()
    }

    fn start_refresh_timers(self: &Arc<Self>) {
        let allocation_interval = *self.lifetime.lock().unwrap_or_else(|e| e.into_inner()) / 2;
        let weak = Arc::downgrade(self);
        let stop = Arc::clone(&self.timer_stop);
        thread::spawn(move || loop {
            if !Self::wait_for_timer(&stop, allocation_interval) { break; }
            let Some(inner) = weak.upgrade() else { break; };
            if inner.closed.load(Ordering::Acquire) { break; }
            let lifetime = *inner.lifetime.lock().unwrap_or_else(|e| e.into_inner());
            let _ = inner.refresh_with_retries(lifetime, false);
        });

        let weak = Arc::downgrade(self);
        let stop = Arc::clone(&self.timer_stop);
        thread::spawn(move || loop {
            if !Self::wait_for_timer(&stop, DEFAULT_PERMISSION_REFRESH) { break; }
            let Some(inner) = weak.upgrade() else { break; };
            if inner.closed.load(Ordering::Acquire) { break; }
            let _ = inner.refresh_permissions();
        });

        let weak = Arc::downgrade(self);
        let stop = Arc::clone(&self.timer_stop);
        thread::spawn(move || loop {
            if !Self::wait_for_timer(&stop, DEFAULT_BINDING_CHECK) { break; }
            let Some(inner) = weak.upgrade() else { break; };
            if inner.closed.load(Ordering::Acquire) { break; }
            let bindings: Vec<_> = inner.bindings.lock().unwrap_or_else(|e| e.into_inner()).by_peer.values().cloned().collect();
            for binding in bindings { inner.maybe_bind(binding); }
        });
    }

    fn close(&self) -> Result<(), TurnError> {
        if self.closed.swap(true, Ordering::AcqRel) { return Err(TurnError::Closed); }
        if let Some(client) = self.client.upgrade() {
            *client.relay.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
        self.read_ready.notify_all();
        {
            let (stopped, changed) = &*self.timer_stop;
            *stopped.lock().unwrap_or_else(|e| e.into_inner()) = true;
            changed.notify_all();
        }
        self.refresh_with_retries(Duration::ZERO, true)
    }

    fn write_to(self: &Arc<Self>, payload: &[u8], peer: SocketAddr) -> Result<usize, TurnError> {
        self.write_to_until(payload, peer, None)
    }

    fn write_to_until(self: &Arc<Self>, payload: &[u8], peer: SocketAddr, deadline: Option<Instant>) -> Result<usize, TurnError> {
        if self.closed.load(Ordering::Acquire) { return Err(TurnError::Closed); }
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
        }
        let permission = {
            let mut permissions = self.permissions.lock().unwrap_or_else(|e| e.into_inner());
            permissions.entry(peer.ip()).or_insert_with(|| Arc::new(Permission {
                addr: peer,
                permitted: AtomicBool::new(false),
                lock: Mutex::new(()),
            })).clone()
        };
        {
            let _permission_guard = loop {
                match permission.lock.try_lock() {
                    Ok(guard) => break guard,
                    Err(std::sync::TryLockError::Poisoned(error)) => break error.into_inner(),
                    Err(std::sync::TryLockError::WouldBlock) => {
                        if deadline.is_some_and(|end| Instant::now() >= end) {
                            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            };
            if !permission.permitted.load(Ordering::Acquire) {
                let mut result = Ok(());
                for _ in 0..MAX_RETRY_ATTEMPTS {
                    result = self.create_permissions_until(&[peer], deadline);
                    if !result.as_ref().err().is_some_and(|error| error.to_string().contains("STALE_NONCE")) {
                        break;
                    }
                }
                if let Err(error) = result {
                    self.permissions.lock().unwrap_or_else(|e| e.into_inner()).remove(&peer.ip());
                    return Err(error);
                }
                permission.permitted.store(true, Ordering::Release);
            }
        }
        let binding = self.bindings.lock().unwrap_or_else(|e| e.into_inner()).by_peer(peer);
        let state = *binding.state.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(state, BindingState::Ready | BindingState::Refresh | BindingState::ReadyUnknown) {
            self.maybe_bind(Arc::clone(&binding));
            let client = self.client()?;
            let mut indication = client.new_message(METHOD_SEND, CLASS_INDICATION)?;
            indication.add(ATTR_DATA, payload);
            indication.add(turn_stun::ATTR_XOR_PEER_ADDRESS, turn_stun::encode_xor_address(peer, &indication.transaction_id));
            indication.add_fingerprint()?;
            client.conn.send_to(&indication.encode()?, self.server_addr)?;
            return Ok(payload.len());
        }
        let padded_length = (payload.len() + 3) & !3;
        let mut frame = Vec::with_capacity(4 + padded_length);
        frame.extend_from_slice(&binding.number.to_be_bytes());
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        frame.extend_from_slice(payload);
        frame.resize(4 + padded_length, 0);
        let client = self.client()?;
        if deadline.is_some_and(|end| Instant::now() >= end) {
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
        }
        client.conn.send_to(&frame, self.server_addr)?;
        if deadline.is_some_and(|end| Instant::now() > end) {
            return Err(TurnError::Io(std::io::Error::new(std::io::ErrorKind::TimedOut, "TURN write deadline exceeded")));
        }
        Ok(payload.len())
    }
}

#[derive(Clone)]
pub struct TurnRelay {
    inner: Arc<TurnRelayInner>,
}

impl TurnRelay {
    pub fn local_addr(&self) -> SocketAddr { self.inner.relayed_addr }

    pub fn write_to(&self, payload: &[u8], peer: SocketAddr) -> Result<usize, TurnError> {
        let deadline = *self.inner.write_deadline.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.write_to_until(payload, peer, deadline)
    }

    pub fn read_from(&self, buffer: &mut [u8], timeout: Option<Duration>) -> Result<(usize, SocketAddr), TurnError> {
        let timeout_deadline = timeout.map(|duration| Instant::now() + duration);
        let mut state = self.inner.read_state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if self.inner.closed.load(Ordering::Acquire) {
                return Err(TurnError::Closed);
            }
            if let Some((data, peer)) = state.queue.pop_front() {
                if data.len() > buffer.len() {
                    return Err(TurnError::Protocol("read buffer too small".into()));
                }
                buffer[..data.len()].copy_from_slice(&data);
                return Ok((data.len(), peer));
            }
            let deadline = match (timeout_deadline, state.deadline) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (Some(a), None) => Some(a),
                (None, Some(b)) => Some(b),
                (None, None) => None,
            };
            if let Some(end) = deadline {
                let remaining = end.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(TurnError::ReadTimeout);
                }
                let (next_state, wait_result) = self.inner.read_ready
                    .wait_timeout(state, remaining)
                    .unwrap_or_else(|e| e.into_inner());
                state = next_state;
                if wait_result.timed_out() && state.queue.is_empty()
                    && !self.inner.closed.load(Ordering::Acquire)
                    && Instant::now() >= end {
                    return Err(TurnError::ReadTimeout);
                }
            } else {
                state = self.inner.read_ready.wait(state).unwrap_or_else(|e| e.into_inner());
            }
        }
    }

    pub fn create_permission(&self, peer: SocketAddr) -> Result<(), TurnError> {
        if self.inner.closed.load(Ordering::Acquire) { return Err(TurnError::Closed); }
        self.inner.create_permissions(&[peer])
    }

    pub fn set_deadline(&self, deadline: Option<Instant>) {
        self.inner.read_state.lock().unwrap_or_else(|e| e.into_inner()).deadline = deadline;
        self.inner.read_ready.notify_all();
    }

    pub fn set_read_deadline(&self, deadline: Option<Instant>) {
        self.set_deadline(deadline);
    }

    pub fn set_write_deadline(&self, deadline: Option<Instant>) {
        *self.inner.write_deadline.lock().unwrap_or_else(|e| e.into_inner()) = deadline;
    }

    pub fn write_to_until(&self, payload: &[u8], peer: SocketAddr, deadline: Option<Instant>) -> Result<usize, TurnError> {
        self.inner.write_to_until(payload, peer, deadline)
    }

    pub fn close(&self) -> Result<(), TurnError> { self.inner.close() }
}



impl PacketConn for TurnRelay {
    fn recv_from(&self, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        self.read_from(buffer, None).map_err(|error| {
            let kind = match &error {
                TurnError::ReadTimeout => std::io::ErrorKind::TimedOut,
                TurnError::Closed => std::io::ErrorKind::BrokenPipe,
                TurnError::Io(io_error) => io_error.kind(),
                _ => std::io::ErrorKind::InvalidData,
            };
            std::io::Error::new(kind, error.to_string())
        })
    }

    fn send_to(&self, buffer: &[u8], address: SocketAddr) -> std::io::Result<usize> {
        self.write_to(buffer, address).map_err(|error| {
            let kind = match &error {
                TurnError::Closed => std::io::ErrorKind::BrokenPipe,
                TurnError::Io(io_error) => io_error.kind(),
                _ => std::io::ErrorKind::Other,
            };
            std::io::Error::new(kind, error.to_string())
        })
    }

    #[cfg(unix)]
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.inner.client.upgrade()
            .map(|client| client.conn.as_raw_fd())
            .unwrap_or(-1)
    }
}

