use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::sync::CancellationToken;

use crate::creds_teams_store::TurnCredentials;
use crate::turn_client::{TurnClient, TurnError, TurnRelay};
use crate::turn_endpoint::{allocate_turn_relay, TurnParams};

#[derive(Debug)]
pub enum TurnSessionError {
    Credentials(String),
    Turn(TurnError),
    Task(String),
}

impl std::fmt::Display for TurnSessionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Credentials(error) => write!(f, "TURN credentials: {error}"),
            Self::Turn(error) => write!(f, "TURN session: {error}"),
            Self::Task(error) => write!(f, "TURN session task: {error}"),
        }
    }
}

impl std::error::Error for TurnSessionError {}

pub struct TurnSession {
    client: Arc<TurnClient>,
    relay: TurnRelay,
}

impl TurnSession {
    pub async fn connect<F, Fut>(
        cancellation: &CancellationToken,
        params: TurnParams,
        stream_id: i64,
        link: &str,
        session_index: isize,
        peer: SocketAddr,
        allocate_gate: Option<&mut tokio::sync::mpsc::Receiver<Instant>>,
        fetch_credentials: F,
    ) -> Result<Self, TurnSessionError>
    where
        F: FnOnce(String, i64) -> Fut,
        Fut: std::future::Future<Output = Result<TurnCredentials, String>>,
    {
        let credentials = crate::credentials::get_or_refresh_credentials(
            cancellation,
            stream_id,
            link,
            fetch_credentials,
        )
        .await
        .map_err(TurnSessionError::Credentials)?;

        if cancellation.is_cancelled() {
            return Err(TurnSessionError::Credentials(
                "credential request cancelled".to_owned(),
            ));
        }

        if let Some(gate) = allocate_gate {
            tokio::select! {
                _ = cancellation.cancelled() => {
                    return Err(TurnSessionError::Credentials(
                        "credential request cancelled".to_owned(),
                    ));
                }
                _ = gate.recv() => {}
            }
        }

        let allocation = tokio::task::spawn_blocking(move || {
            allocate_turn_relay(&params, &credentials, session_index, peer)
        })
        .await
        .map_err(|error| TurnSessionError::Task(error.to_string()))?
        .map_err(TurnSessionError::Turn)?;

        Ok(Self {
            client: allocation.0,
            relay: allocation.1,
        })
    }

    pub fn client(&self) -> &Arc<TurnClient> {
        &self.client
    }

    pub fn relay(&self) -> &TurnRelay {
        &self.relay
    }

    pub fn start_binding_keepalive(
        &self,
        cancellation: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let client = Arc::clone(&self.client);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(10));
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = cancellation.cancelled() => return,
                    _ = ticker.tick() => {
                        let _ = client.send_binding_request();
                    }
                }
            }
        })
    }

    pub fn close(&self) -> Result<(), TurnError> {
        let relay_result = self.relay.close();
        self.client.close();
        relay_result
    }
}
