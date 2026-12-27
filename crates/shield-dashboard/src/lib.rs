use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json},
    routing::get,
    Router,
};
use parking_lot::Mutex;
use serde::Serialize;
use shield_core::{EngineStats, HealthStatus, ThreatEvent};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::oneshot;

const INDEX_HTML: &str = include_str!("../assets/index.html");

pub trait TelemetryProvider: Send + Sync + 'static {
    fn stats(&self) -> EngineStats;
    fn active_flows(&self) -> usize;
    fn health(&self) -> HealthStatus;
    fn recent_threats(&self, limit: usize) -> Vec<ThreatEvent>;
}

#[derive(Serialize)]
struct DashboardStats {
    #[serde(flatten)]
    engine: EngineStats,
    active_flows: usize,
}

#[derive(Clone)]
struct AppState {
    provider: Arc<dyn TelemetryProvider>,
    auth_token: Option<String>,
}

fn check_auth(state: &AppState, headers: &HeaderMap) -> Result<(), StatusCode> {
    if let Some(expected) = &state.auth_token {
        let auth = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if auth != format!("Bearer {}", expected) {
            return Err(StatusCode::UNAUTHORIZED);
        }
    }
    Ok(())
}

async fn index_handler() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn health_handler(State(state): State<AppState>) -> impl IntoResponse {
    Json(state.provider.health())
}

async fn stats_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<DashboardStats>, StatusCode> {
    check_auth(&state, &headers)?;
    Ok(Json(DashboardStats {
        engine: state.provider.stats(),
        active_flows: state.provider.active_flows(),
    }))
}

async fn threats_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<ThreatEvent>>, StatusCode> {
    check_auth(&state, &headers)?;
    Ok(Json(state.provider.recent_threats(50)))
}

pub struct DashboardServer {
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    addr: SocketAddr,
}

impl DashboardServer {
    pub fn start(
        host: &str,
        port: u16,
        provider: Arc<dyn TelemetryProvider>,
        auth_token: Option<String>,
    ) -> Result<Self, String> {
        let addr: SocketAddr = format!("{}:{}", host, port)
            .parse()
            .map_err(|e| format!("Invalid dashboard bind address: {}", e))?;

        let (tx, rx) = oneshot::channel::<()>();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<Result<SocketAddr, String>>();

        let handle = std::thread::Builder::new()
            .name("shield-dashboard".into())
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                    .expect("failed to build dashboard tokio runtime");

                rt.block_on(async move {
                    let state = AppState {
                        provider,
                        auth_token,
                    };
                    let app = Router::new()
                        .route("/", get(index_handler))
                        .route("/api/health", get(health_handler))
                        .route("/api/stats", get(stats_handler))
                        .route("/api/threats", get(threats_handler))
                        .with_state(state);

                    let listener = match tokio::net::TcpListener::bind(addr).await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = ready_tx.send(Err(e.to_string()));
                            return;
                        }
                    };
                    let local_addr = listener.local_addr().unwrap_or(addr);
                    let _ = ready_tx.send(Ok(local_addr));

                    let _ = axum::serve(listener, app)
                        .with_graceful_shutdown(async {
                            let _ = rx.await;
                        })
                        .await;
                });
            })
            .map_err(|e| e.to_string())?;

        let bound_addr = ready_rx.recv().map_err(|e| e.to_string())??;

        Ok(Self {
            shutdown_tx: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(handle)),
            addr: bound_addr,
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(&self) {
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
        if let Some(handle) = self.thread.lock().take() {
            let _ = handle.join();
        }
    }
}

impl Drop for DashboardServer {
    fn drop(&mut self) {
        self.stop();
    }
}
