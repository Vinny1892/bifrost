//! WebRTC signaling server over WebSocket.
//!
//! The signaling server is a **relay only**: it forwards messages verbatim
//! from one peer to the other. No WebRTC logic runs on the server.
//!
//! # Connection flow
//!
//! ```text
//! Peer A connects → ws://<host>/ws/signal/{session_id}   (slot = 'a')
//! Peer B connects → ws://<host>/ws/signal/{session_id}   (slot = 'b')
//!
//! Peer A sends { "type": "offer",  "sdp": "..." }
//!   → server forwards to Peer B
//! Peer B sends { "type": "answer", "sdp": "..." }
//!   → server forwards to Peer A
//! Both peers exchange ICE candidates through the server
//! P2P connection established → file transfer starts
//! Either peer sends { "type": "bye" } or disconnects
//!   → server notifies the other peer and closes the session
//! ```
//!
//! # Capacity and abuse limits
//!
//! * Both peers must be signed in (session cookie sent with the upgrade);
//!   otherwise `401`.
//! * The session must exist in `p2p_sessions` and not be expired or closed;
//!   otherwise the upgrade is refused with `404`.
//! * Each `session_id` allows exactly **two** peers.
//! * Only signaling messages are relayed: text frames up to 64 KiB holding a
//!   JSON object whose `type` is `offer`, `answer`, `ice-candidate`, `bye` or
//!   `error`. Anything else closes the connection.
//! * At most [`MAX_MESSAGES`] messages per connection, a bounded outgoing
//!   queue, and a hard connection lifetime of [`MAX_LIFETIME`] — the relay
//!   can't be used as a general-purpose tunnel.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use sqlx::SqlitePool;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::models::SignalMessage;

/// Largest accepted WebSocket message.
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// Messages one connection may send before it is closed. A normal handshake
/// needs a few dozen.
pub const MAX_MESSAGES: usize = 500;
/// Hard cap on how long a signaling connection stays open.
pub const MAX_LIFETIME: std::time::Duration = std::time::Duration::from_secs(2 * 60 * 60);
/// Messages queued for a peer before it is considered stuck.
const QUEUE_DEPTH: usize = 64;

/// Signaling message types the relay forwards.
const ALLOWED_TYPES: &[&str] = &["offer", "answer", "ice-candidate", "bye", "error"];

/// A bounded channel for forwarding WebSocket messages to a peer.
type PeerTx = mpsc::Sender<Message>;

fn send_to(tx: &PeerTx, msg: Message) {
    if tx.try_send(msg).is_err() {
        tracing::debug!("signaling peer queue full or closed; message dropped");
    }
}

/// Whether `text` is a signaling message we are willing to relay.
pub fn is_allowed_signal(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .and_then(|v| v.get("type").and_then(|t| t.as_str()).map(str::to_owned))
        .is_some_and(|t| ALLOWED_TYPES.contains(&t.as_str()))
}

/// State for the signaling route.
#[derive(Clone)]
pub struct SignalingState {
    pub registry: SignalingRegistry,
    pub db: SqlitePool,
}

/// In-memory registry of active signaling sessions.
///
/// Cheap to clone — the inner data is behind an `Arc`.
#[derive(Default, Clone)]
pub struct SignalingRegistry(Arc<Mutex<HashMap<Uuid, SessionSlots>>>);

#[derive(Default)]
struct SessionSlots {
    peer_a: Option<PeerTx>,
    peer_b: Option<PeerTx>,
}

impl SignalingRegistry {
    /// Registers `tx` for `session_id` with an explicit role.
    ///
    /// `is_sender = true` → slot `'a'`; `false` → slot `'b'`.
    ///
    /// Returns the assigned slot, or `None` if that slot is already taken.
    /// When both slots are filled after this registration, `PeerJoined` is
    /// sent to the sender (slot `'a'`) so it creates the WebRTC offer.
    pub fn register(&self, session_id: Uuid, tx: PeerTx, is_sender: bool) -> Option<char> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let slots = map.entry(session_id).or_default();

        if is_sender {
            if slots.peer_a.is_some() {
                tracing::warn!("Session {}: Sender slot already occupied", session_id);
                return None;
            }
            tracing::info!("Session {}: Sender (Peer A) registered", session_id);
            slots.peer_a = Some(tx);
            // If receiver already connected, notify sender immediately.
            if slots.peer_b.is_some() {
                tracing::info!("Session {}: Receiver already present — notifying sender", session_id);
                if let Some(ref peer_a) = slots.peer_a {
                    let msg = Message::Text(
                        serde_json::to_string(&SignalMessage::PeerJoined).unwrap_or_default().into(),
                    );
                    send_to(peer_a, msg);
                }
            }
            Some('a')
        } else {
            if slots.peer_b.is_some() {
                tracing::warn!("Session {}: Receiver slot already occupied", session_id);
                return None;
            }
            tracing::info!("Session {}: Receiver (Peer B) registered", session_id);
            slots.peer_b = Some(tx);
            // If sender already connected, notify sender now.
            if let Some(ref peer_a) = slots.peer_a {
                tracing::info!("Session {}: Notifying sender that receiver joined", session_id);
                let msg = Message::Text(
                    serde_json::to_string(&SignalMessage::PeerJoined).unwrap_or_default().into(),
                );
                send_to(peer_a, msg);
            }
            Some('b')
        }
    }

    /// Forwards `msg` to the peer opposite `from_slot`.
    pub fn forward(&self, session_id: Uuid, from_slot: char, msg: Message) {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slots) = map.get(&session_id) {
            tracing::debug!("Session {}: Forwarding message from slot '{}'", session_id, from_slot);
            let target = if from_slot == 'a' {
                slots.peer_b.as_ref()
            } else {
                slots.peer_a.as_ref()
            };
            if let Some(tx) = target {
                send_to(tx, msg);
            } else {
                tracing::warn!("Session {}: Target peer not found for slot '{}'", session_id, from_slot);
            }
        }
    }

    /// Removes `slot` from the session and sends a `bye` to the remaining peer.
    ///
    /// When both peers are gone the session entry is removed from the map.
    pub fn remove(&self, session_id: Uuid, slot: char) {
        tracing::info!("Session {}: Removing peer '{}'", session_id, slot);
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slots) = map.get_mut(&session_id) {
            let bye = Message::Text(
                serde_json::to_string(&SignalMessage::Bye).unwrap_or_default().into(),
            );
            if slot == 'a' {
                slots.peer_a = None;
                if let Some(tx) = &slots.peer_b {
                    send_to(tx, bye);
                }
            } else {
                slots.peer_b = None;
                if let Some(tx) = &slots.peer_a {
                    send_to(tx, bye);
                }
            }
            if slots.peer_a.is_none() && slots.peer_b.is_none() {
                tracing::info!("Session {}: Both peers disconnected, clearing session map", session_id);
                map.remove(&session_id);
            }
        }
    }

    /// Whether both peers of `session_id` are connected.
    pub fn both_connected(&self, session_id: Uuid) -> bool {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&session_id)
            .is_some_and(|s| s.peer_a.is_some() && s.peer_b.is_some())
    }

    /// Whether nobody is connected to `session_id`.
    pub fn is_empty(&self, session_id: Uuid) -> bool {
        !self.0.lock().unwrap_or_else(|e| e.into_inner()).contains_key(&session_id)
    }
}

// ── Axum handler ─────────────────────────────────────────────────────────────

/// Query parameters for the signaling WebSocket endpoint.
#[derive(serde::Deserialize)]
pub struct SignalingQuery {
    role: Option<String>,
}

/// Axum WebSocket upgrade handler for `GET /ws/signal/{session_id}`.
///
/// Refuses unauthenticated peers (`401`) and sessions that don't exist,
/// expired or were closed (`404`). The
/// `?role=sender` / `?role=receiver` query parameter picks the peer slot.
pub async fn signaling_ws_handler(
    ws: WebSocketUpgrade,
    Path(session_id): Path<Uuid>,
    Query(query): Query<SignalingQuery>,
    State(state): State<SignalingState>,
    headers: HeaderMap,
) -> Response {
    if super::auth::user_from_headers(&state.db, &headers).await.is_err() {
        return (StatusCode::UNAUTHORIZED, "not authenticated").into_response();
    }
    match super::sessions::get_active_session(&state.db, session_id).await {
        Ok(Some(_)) => {}
        Ok(None) => return (StatusCode::NOT_FOUND, "session not found or expired").into_response(),
        Err(e) => {
            tracing::error!("signaling session lookup failed: {e}");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }

    let is_sender = query.role.as_deref() != Some("receiver");
    ws.max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _ = tokio::time::timeout(
                MAX_LIFETIME,
                relay_loop(socket, session_id, state, is_sender),
            )
            .await;
        })
}

async fn relay_loop(socket: WebSocket, session_id: Uuid, state: SignalingState, is_sender: bool) {
    let registry = state.registry.clone();
    let (tx, mut rx) = mpsc::channel::<Message>(QUEUE_DEPTH);

    let slot = match registry.register(session_id, tx, is_sender) {
        Some(s) => s,
        None => return, // slot already taken — reject silently
    };

    if registry.both_connected(session_id) {
        if let Err(e) = super::sessions::mark_handshaking(&state.db, session_id).await {
            tracing::warn!("failed to mark session {session_id} handshaking: {e}");
        }
    }

    let (mut ws_tx, mut ws_rx) = socket.split();

    let write_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if ws_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut count = 0usize;
    while let Some(Ok(msg)) = ws_rx.next().await {
        match msg {
            Message::Close(_) => break,
            Message::Text(ref text) => {
                count += 1;
                if count > MAX_MESSAGES || !is_allowed_signal(text) {
                    tracing::warn!("Session {session_id}: closing peer '{slot}' (limit or disallowed message)");
                    break;
                }
                registry.forward(session_id, slot, msg);
            }
            Message::Binary(_) => break,
            _ => {}
        }
    }

    registry.remove(session_id, slot);
    write_task.abort();

    if registry.is_empty(session_id) {
        if let Err(e) = super::sessions::close_session(&state.db, session_id).await {
            tracing::warn!("failed to close session {session_id}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_two_peers() {
        let registry = SignalingRegistry::default();
        let id = Uuid::new_v4();

        let (tx_a, _rx_a) = mpsc::channel(QUEUE_DEPTH);
        let (tx_b, _rx_b) = mpsc::channel(QUEUE_DEPTH);

        assert_eq!(registry.register(id, tx_a, true), Some('a'));
        assert_eq!(registry.register(id, tx_b, false), Some('b'));
    }

    #[test]
    fn receiver_first_then_sender_notified() {
        let registry = SignalingRegistry::default();
        let id = Uuid::new_v4();

        let (tx_a, mut rx_a) = mpsc::channel(QUEUE_DEPTH);
        let (tx_b, _rx_b) = mpsc::channel(QUEUE_DEPTH);

        // Receiver connects first.
        assert_eq!(registry.register(id, tx_b, false), Some('b'));
        // Sender connects second — should immediately receive PeerJoined.
        assert_eq!(registry.register(id, tx_a, true), Some('a'));

        let msg = rx_a.try_recv().expect("sender should receive PeerJoined");
        if let Message::Text(text) = msg {
            let signal: SignalMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(signal, SignalMessage::PeerJoined));
        } else {
            panic!("expected text message");
        }
    }

    #[test]
    fn duplicate_sender_rejected() {
        let registry = SignalingRegistry::default();
        let id = Uuid::new_v4();

        let (tx_a1, _) = mpsc::channel(QUEUE_DEPTH);
        let (tx_a2, _) = mpsc::channel(QUEUE_DEPTH);

        registry.register(id, tx_a1, true);
        assert_eq!(registry.register(id, tx_a2, true), None);
    }

    #[test]
    fn remove_sends_bye_to_other_peer() {
        let registry = SignalingRegistry::default();
        let id = Uuid::new_v4();

        let (tx_a, _rx_a) = mpsc::channel(QUEUE_DEPTH);
        let (tx_b, mut rx_b) = mpsc::channel(QUEUE_DEPTH);

        registry.register(id, tx_a, true);
        registry.register(id, tx_b, false);
        registry.remove(id, 'a'); // Peer A disconnects

        // Peer B should have received a bye message.
        let msg = rx_b.try_recv().expect("peer B should receive bye");
        if let Message::Text(text) = msg {
            let signal: SignalMessage = serde_json::from_str(&text).unwrap();
            assert!(matches!(signal, SignalMessage::Bye));
        } else {
            panic!("expected text message");
        }
    }

    #[test]
    fn session_removed_after_both_peers_leave() {
        let registry = SignalingRegistry::default();
        let id = Uuid::new_v4();

        let (tx_a, _rx_a) = mpsc::channel(QUEUE_DEPTH);
        let (tx_b, _rx_b) = mpsc::channel(QUEUE_DEPTH);

        registry.register(id, tx_a, true);
        registry.register(id, tx_b, false);
        registry.remove(id, 'a');
        registry.remove(id, 'b');

        assert!(registry.is_empty(id));
    }

    #[test]
    fn only_signaling_messages_are_allowed() {
        assert!(is_allowed_signal(r#"{"type":"offer","sdp":"v=0"}"#));
        assert!(is_allowed_signal(r#"{"type":"ice-candidate","candidate":{}}"#));
        assert!(!is_allowed_signal(r#"{"type":"chunk","data":"AAAA"}"#));
        assert!(!is_allowed_signal("not json"));
        assert!(!is_allowed_signal(r#"{"sdp":"no type"}"#));
    }

    #[test]
    fn forward_a_to_b() {
        let registry = SignalingRegistry::default();
        let id = Uuid::new_v4();

        let (tx_a, _rx_a) = mpsc::channel(QUEUE_DEPTH);
        let (tx_b, mut rx_b) = mpsc::channel(QUEUE_DEPTH);

        registry.register(id, tx_a, true);
        registry.register(id, tx_b, false);

        let payload = Message::Text(r#"{"type":"offer","sdp":"v=0"}"#.to_owned().into());
        registry.forward(id, 'a', payload);

        let received = rx_b.try_recv().expect("peer B should receive the message");
        if let Message::Text(t) = received {
            assert!(t.contains("offer"));
        } else {
            panic!("expected text");
        }
    }
}
