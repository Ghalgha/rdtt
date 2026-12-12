use std::collections::HashMap;
use bytes::Bytes;
use std::net::{SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use std::future::{poll_fn, Future};
use std::io;
use std::error::Error;
use std::fs::File;
use std::io::BufReader;
use std::pin::Pin;
use std::task::{Context, Poll};

use axum::extract::ConnectInfo;
use axum::http::StatusCode;
use axum::Router;
use axum::body::Body;
use axum::http::{Request, Response};
use http_body::{Body as HttpBody, Frame};
use tower::Service;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep};
use tokio_rustls::TlsAcceptor;
use tower_http::timeout::TimeoutLayer;
use hyper_util::service::TowerToHyperService;
use tokio_util::sync::CancellationToken;

struct ServerFlags {
    listen: String,
    listen_direct: String,
    listen_raw: String,
    admin_listen: String,
    admin_token_file: String,
    admin_cert: String,
    admin_key: String,
    wg_port: u16,
    config_dir: String,
    password: String,
    password_file: String,
    admin: String,
    bot_token: String,
    bot_token_file: String,
    dns: String,
}

impl Default for ServerFlags {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:56000".into(),
            listen_direct: String::new(),
            listen_raw: String::new(),
            admin_listen: String::new(),
            admin_token_file: String::new(),
            admin_cert: String::new(),
            admin_key: String::new(),
            wg_port: crate::server_core::DEFAULT_INTERNAL_WG_PORT,
            config_dir: "/etc/wdtt".into(),
            password: String::new(),
            password_file: String::new(),
            admin: String::new(),
            bot_token: String::new(),
            bot_token_file: String::new(),
            dns: crate::server_core::DEFAULT_DNS.into(),
        }
    }
}

impl ServerFlags {
    fn parse() -> Result<Self, String> {
        let mut flags = Self::default();
        let mut values = HashMap::new();
        let mut args = std::env::args().skip(1);
        while let Some(argument) = args.next() {
            let argument = argument.trim_start_matches('-');
            if argument == "h" || argument == "help" {
                eprintln!("Usage of rdtt-server:");
                eprintln!("  -admin string\n        Telegram Admin ID");
                eprintln!("  -admin-cert string\n        TLS сертификат admin API");
                eprintln!("  -admin-key string\n        TLS ключ admin API");
                eprintln!("  -admin-listen string\n        HTTPS адрес admin API; пусто = выключено");
                eprintln!("  -admin-token-file string\n        файл токена admin API");
                eprintln!("  -bot-token string\n        Telegram Bot Token");
                eprintln!("  -bot-token-file string\n        файл Telegram Bot Token");
                eprintln!("  -config-dir string\n        директория конфигурации (default \"/etc/wdtt\")");
                eprintln!("  -dns string\n        DNS серверы для клиентов (default \"8.8.8.8\")");
                eprintln!("  -listen string\n        DTLS адрес (default \"0.0.0.0:56000\")");
                eprintln!("  -listen-direct string\n        адрес для клиентов без DTLS (RTP-obfs AEAD напрямую); пусто = выключено");
                eprintln!("  -listen-raw string\n        адрес для raw-IP клиентов без WireGuard (свой TUN/NAT); пусто = выключено");
                eprintln!("  -password string\n        пароль владельца");
                eprintln!("  -password-file string\n        файл пароля владельца");
                eprintln!("  -wg-port int\n        WireGuard UDP порт (default {})", crate::server_core::DEFAULT_INTERNAL_WG_PORT);
                std::process::exit(0);
            }
            let (name, value) = if let Some((name, value)) = argument.split_once('=') {
                (name.to_owned(), value.to_owned())
            } else {
                let value = args.next().ok_or_else(|| format!("flag needs an argument: -{argument}"))?;
                (argument.to_owned(), value)
            };
            values.insert(name, value);
        }

        for (name, value) in values {
            match name.as_str() {
                "listen" => flags.listen = value,
                "listen-direct" => flags.listen_direct = value,
                "listen-raw" => flags.listen_raw = value,
                "admin-listen" => flags.admin_listen = value,
                "admin-token-file" => flags.admin_token_file = value,
                "admin-cert" => flags.admin_cert = value,
                "admin-key" => flags.admin_key = value,
                "wg-port" => {
                    flags.wg_port = value.parse::<u16>()
                        .map_err(|error| format!("invalid -wg-port: {error}"))?;
                }
                "config-dir" => flags.config_dir = value,
                "password" => flags.password = value,
                "password-file" => flags.password_file = value,
                "admin" => flags.admin = value,
                "bot-token" => flags.bot_token = value,
                "bot-token-file" => flags.bot_token_file = value,
                "dns" => flags.dns = value,
                _ => return Err(format!("flag provided but not defined: -{name}")),
            }
        }
        Ok(flags)
    }
}

fn resolve_socket_addr(value: &str) -> Result<SocketAddr, String> {
    value.to_socket_addrs()
        .map_err(|error| format!("{value}: {error}"))?
        .next()
        .ok_or_else(|| format!("{value}: address resolved to no endpoints"))
}

enum ServerSignal {
    Hangup(bool),
}

type ListenerRegistry = Arc<Mutex<Vec<Arc<crate::server_listener::WrappedUdpListener>>>>;

fn register_listener(
    registry: &ListenerRegistry,
    listener: Arc<crate::server_listener::WrappedUdpListener>,
    cancelled: &AtomicBool,
) {
    let mut registry = registry.lock().unwrap();
    if cancelled.load(Ordering::Acquire) {
        listener.shutdown();
    }
    registry.push(listener);
}

async fn shutdown_after_signal(
    registry: ListenerRegistry,
    cancelled: Arc<AtomicBool>,
    cancellation: CancellationToken,
) -> ! {
    cancelled.store(true, Ordering::Release);
    cancellation.cancel();

    let listeners = registry.lock().unwrap().clone();
    for listener in listeners {
        listener.shutdown();
    }

    {
        let mut db = crate::server_runtime::runtime().db.lock().unwrap();
        crate::server_runtime::flush_raw_device_traffic_locked(&mut db);
        let _ = crate::server_runtime::save_db_locked(&db);
    }

    tokio::time::sleep(Duration::from_secs(2)).await;
    std::process::exit(0);
}

type ConnectionThreads = Arc<Mutex<Vec<JoinHandle<()>>>>;

fn retain_connection_thread(threads: &ConnectionThreads, handle: JoinHandle<()>) {
    let mut threads = threads.lock().unwrap();
    let mut index = 0;
    while index < threads.len() {
        if threads[index].is_finished() {
            let finished = threads.swap_remove(index);
            let _ = finished.join();
        } else {
            index += 1;
        }
    }
    threads.push(handle);
}

fn spawn_dtls_accept_loop(
    listener: Arc<crate::server_listener::WrappedUdpListener>,
    running: Arc<crate::wireguard::RunningWireGuard>,
    config: Arc<rtci_dtls::config::HandshakeConfig>,
    dns: String,
    wg_endpoint: SocketAddr,
    cancelled: Arc<AtomicBool>,
    threads: ConnectionThreads,
) -> JoinHandle<()> {
    thread::Builder::new().name("server-dtls-accept".into()).spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            let (packet_connection, _) = match listener.accept() {
                Ok(value) => value,
                Err(error) => {
                    if cancelled.load(Ordering::Acquire) { break; }
                    crate::server_log!("[DTLS] accept: {error}");
                    continue;
                }
            };
            let running = Arc::clone(&running);
            let config = Arc::clone(&config);
            let dns = dns.clone();
            let threads_for_connection = Arc::clone(&threads);
            let handle = thread::spawn(move || {
                crate::server_runtime::TOTAL_CONNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                match crate::server_dtls::ServerDtlsConnection::accept(packet_connection, config) {
                    Ok(connection) => {
                        let connection: Arc<dyn crate::server_connections::BidirectionalConnection> = connection;
                        if let Err(error) = crate::server_connections::handle_direct_connection_counted(
                            connection, &running, &dns, wg_endpoint,
                        ) {
                            crate::server_log!("[DTLS] connection: {error}");
                        }
                    }
                    Err(error) if error.contains("diagnostic probe") => {}
                    Err(error) => crate::server_log!("[DTLS] handshake: {error}"),
                }
            });
            retain_connection_thread(&threads_for_connection, handle);
        }
    }).expect("DTLS accept thread")
}

fn spawn_direct_accept_loop(
    listener: Arc<crate::server_listener::WrappedUdpListener>,
    running: Arc<crate::wireguard::RunningWireGuard>,
    dns: String,
    wg_endpoint: SocketAddr,
    cancelled: Arc<AtomicBool>,
    threads: ConnectionThreads,
) -> JoinHandle<()> {
    thread::Builder::new().name("server-direct-accept".into()).spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            let (packet_connection, remote) = match listener.accept() {
                Ok(value) => value,
                Err(error) => {
                    if cancelled.load(Ordering::Acquire) { break; }
                    crate::server_log!("[DIRECT] accept: {error}");
                    continue;
                }
            };
            let running = Arc::clone(&running);
            let dns = dns.clone();
            let handle = thread::spawn(move || {
                let direct = Arc::new(crate::server_connections::DirectConnection::new(
                    packet_connection, remote,
                ));
                let connection: Arc<dyn crate::server_connections::BidirectionalConnection> = direct;
                if let Err(error) = crate::server_connections::handle_direct_connection(
                    connection, &running, &dns, wg_endpoint,
                ) {
                    crate::server_log!("[DIRECT] connection: {error}");
                }
            });
            retain_connection_thread(&threads, handle);
        }
    }).expect("direct accept thread")
}

fn spawn_raw_accept_loop(
    listener: Arc<crate::server_listener::WrappedUdpListener>,
    router: Arc<crate::raw_downlink::RawRouter>,
    dns: String,
    cancelled: Arc<AtomicBool>,
    threads: ConnectionThreads,
) -> JoinHandle<()> {
    thread::Builder::new().name("server-raw-accept".into()).spawn(move || {
        while !cancelled.load(Ordering::Acquire) {
            let (packet_connection, remote) = match listener.accept() {
                Ok(value) => value,
                Err(error) => {
                    if cancelled.load(Ordering::Acquire) { break; }
                    crate::server_log!("[RAW] accept: {error}");
                    continue;
                }
            };
            let router = Arc::clone(&router);
            let dns = dns.clone();
            let cancelled_for_connection = Arc::clone(&cancelled);
            let handle = thread::spawn(move || {
                let direct = Arc::new(crate::server_connections::DirectConnection::new(
                    packet_connection, remote,
                ));
                let connection: Arc<dyn crate::server_connections::BidirectionalConnection> = direct;
                crate::raw_connection::handle_conn_raw(
                    connection, router, &dns, &cancelled_for_connection,
                );
            });
            retain_connection_thread(&threads, handle);
        }
    }).expect("raw accept thread")
}

fn join_connections(threads: &ConnectionThreads) {
    for thread in threads.lock().unwrap().drain(..) {
        let _ = thread.join();
    }
}

struct TimedTcpStream {
    stream: tokio::net::TcpStream,
    read_deadline: Pin<Box<Sleep>>,
    request_read_deadline: Pin<Box<Sleep>>,
    request_read_active: bool,
    request_read_timeout_enabled: bool,
    request_generation: Arc<std::sync::atomic::AtomicU64>,
    observed_request_generation: u64,
}

impl TimedTcpStream {
    fn new(
        stream: tokio::net::TcpStream,
        request_generation: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        let observed_request_generation = request_generation.load(Ordering::Acquire);
        Self {
            stream,
            read_deadline: Box::pin(tokio::time::sleep(Duration::from_secs(30))),
            request_read_deadline: Box::pin(tokio::time::sleep(Duration::from_secs(10))),
            request_read_active: false,
            request_read_timeout_enabled: true,
            request_generation,
            observed_request_generation,
        }
    }

    fn disable_request_read_timeout(&mut self) {
        self.request_read_timeout_enabled = false;
        self.request_read_active = false;
    }

    fn reset_read_deadline(&mut self) {
        self.read_deadline.as_mut().reset(Instant::now() + Duration::from_secs(30));
    }

    fn reset_request_read_deadline(&mut self) {
        self.request_read_deadline.as_mut().reset(Instant::now() + Duration::from_secs(10));
    }

}

impl AsyncRead for TimedTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let request_generation = self.request_generation.load(Ordering::Acquire);
        if request_generation != self.observed_request_generation {
            self.observed_request_generation = request_generation;
            self.request_read_active = false;
        }
        if self.read_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP idle timeout")));
        }
        if self.request_read_timeout_enabled && self.request_read_active && self.request_read_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP request read timeout")));
        }
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if result.is_ready() && buffer.filled().len() > before {
            self.reset_read_deadline();
            if self.request_read_timeout_enabled && !self.request_read_active {
                self.reset_request_read_deadline();
                self.request_read_active = true;
            }
        }
        result
    }
}

impl AsyncWrite for TimedTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buffer);
        if matches!(result, Poll::Ready(Ok(n)) if n > 0) {
            self.reset_read_deadline();
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.reset_read_deadline();
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[derive(Clone)]
struct RequestReadTimeoutService<S> {
    inner: S,
    request_generation: Arc<std::sync::atomic::AtomicU64>,
}

impl<S> RequestReadTimeoutService<S> {
    fn new(inner: S, request_generation: Arc<std::sync::atomic::AtomicU64>) -> Self {
        Self { inner, request_generation }
    }
}

impl<S> Service<Request<hyper::body::Incoming>> for RequestReadTimeoutService<S>
where
    S: Service<Request<Body>, Response = Response<Body>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
{
    type Response = Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<hyper::body::Incoming>) -> Self::Future {
        let (parts, body) = request.into_parts();
        let request = Request::from_parts(parts, Body::new(body));
        let future = self.inner.call(request);
        let request_generation = Arc::clone(&self.request_generation);
        Box::pin(async move {
            let response = future.await?;
            if response.body().is_end_stream() {
                request_generation.fetch_add(1, Ordering::Release);
                Ok(response.map(|_| Body::empty()))
            } else {
                Ok(response.map(|body| {
                    Body::new(RequestReadTimeoutBody {
                        inner: body,
                        request_generation,
                        reset: false,
                    })
                }))
            }
        })
    }
}

struct RequestReadTimeoutBody<B> {
    inner: B,
    request_generation: Arc<std::sync::atomic::AtomicU64>,
    reset: bool,
}

impl<B> http_body::Body for RequestReadTimeoutBody<B>
where
    B: http_body::Body + Unpin,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        let result = Pin::new(&mut this.inner).poll_frame(cx);
        if !this.reset
            && (matches!(&result, Poll::Ready(None)) || this.inner.is_end_stream())
        {
            this.request_generation.fetch_add(1, Ordering::Release);
            this.reset = true;
        }
        result
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

struct HttpWriteTimeoutStream<S> {
    stream: S,
    write_deadline: Pin<Box<Sleep>>,
    write_deadline_active: bool,
    header_tail: [u8; 4],
    header_tail_len: usize,
}

impl<S> HttpWriteTimeoutStream<S> {
    fn new(stream: S) -> Self {
        Self {
            stream,
            write_deadline: Box::pin(tokio::time::sleep(Duration::from_secs(10))),
            write_deadline_active: false,
            header_tail: [0; 4],
            header_tail_len: 0,
        }
    }

    fn observe_read_data(&mut self, data: &[u8]) {
        for byte in data {
            if self.header_tail_len < 4 {
                self.header_tail[self.header_tail_len] = *byte;
                self.header_tail_len += 1;
            } else {
                self.header_tail.copy_within(1..4, 0);
                self.header_tail[3] = *byte;
            }
            if self.header_tail_len == 4 && self.header_tail == *b"\r\n\r\n" {
                self.write_deadline.as_mut().reset(Instant::now() + Duration::from_secs(10));
                self.write_deadline_active = true;
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpWriteTimeoutStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buffer);
        if result.is_ready() && buffer.filled().len() > before {
            let data = buffer.filled()[before..].to_vec();
            self.observe_read_data(&data);
        }
        result
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpWriteTimeoutStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.write_deadline_active && self.write_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP write timeout")));
        }
        Pin::new(&mut self.stream).poll_write(cx, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_deadline_active && self.write_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP write timeout")));
        }
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.write_deadline_active && self.write_deadline.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::TimedOut, "HTTP write timeout")));
        }
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

async fn serve_profile_api(
    address: SocketAddr,
    cancellation: CancellationToken,
) -> Result<(), String> {
    let listener = tokio::net::TcpListener::bind(address).await
        .map_err(|error| format!("HTTP API listen {address}: {error}"))?;
    let app: Router = crate::profile_http::register_profile_api_routes();

    loop {
        let (stream, remote) = tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted
                .map_err(|error| format!("HTTP API accept: {error}"))?,
        };
        let app = app.clone();
        let cancellation = cancellation.clone();
        tokio::spawn(async move {
            let request_generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let service = RequestReadTimeoutService::new(
                app.layer(axum::Extension(ConnectInfo(remote))),
                Arc::clone(&request_generation),
            );
            let mut builder = hyper::server::conn::http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(5))
                .max_header_size(16 * 1024)
                .keep_alive(true);
            tokio::select! {
                _ = cancellation.cancelled() => {},
                result = builder.serve_connection(
                    TokioIo::new(HttpWriteTimeoutStream::new(TimedTcpStream::new(
                        stream,
                        Arc::clone(&request_generation),
                    ))),
                    TowerToHyperService::new(service),
                ) => {
                    if let Err(error) = result {
                        crate::server_log!("[API] [ERR] connection: {error}");
                    }
                }
            }
        });
    }
}

struct H2RecvBody {
    stream: h2::RecvStream,
    data_done: bool,
    trailers_done: bool,
    read_timed_out: bool,
    read_deadline: Pin<Box<Sleep>>,
}

impl H2RecvBody {
    fn new(stream: h2::RecvStream) -> Self {
        Self {
            stream,
            data_done: false,
            trailers_done: false,
            read_timed_out: false,
            read_deadline: Box::pin(tokio::time::sleep(Duration::from_secs(10))),
        }
    }
}

impl http_body::Body for H2RecvBody {
    type Data = Bytes;
    type Error = Box<dyn Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.as_mut().get_mut();
        if this.read_timed_out || (this.data_done && this.trailers_done) || this.stream.is_end_stream() {
            return Poll::Ready(None);
        }
        if this.read_deadline.as_mut().poll(cx).is_ready() {
            this.read_timed_out = true;
            return Poll::Ready(Some(Err(Box::new(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP/2 request read timeout",
            )))));
        }
        if !this.data_done {
            match this.stream.poll_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(data))) => {
                    let _ = this.stream.flow_control().release_capacity(data.len());
                    return Poll::Ready(Some(Ok(Frame::data(data))));
                }
                Poll::Ready(Some(Err(error))) => return Poll::Ready(Some(Err(Box::new(error)))),
                Poll::Ready(None) => this.data_done = true,
            }
        }

        if !this.trailers_done {
            match this.stream.poll_trailers(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(Some(trailers))) => {
                    this.trailers_done = true;
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                }
                Poll::Ready(Ok(None)) => {
                    this.trailers_done = true;
                    Poll::Ready(None)
                }
                Poll::Ready(Err(error)) => {
                    this.trailers_done = true;
                    Poll::Ready(Some(Err(Box::new(error))))
                }
            }
        } else {
            Poll::Ready(None)
        }
    }

    fn is_end_stream(&self) -> bool {
        self.read_timed_out || self.trailers_done || self.stream.is_end_stream()
    }
}

async fn send_h2_data(
    stream: &mut h2::SendStream<Bytes>,
    mut data: Bytes,
) -> Result<(), String> {
    while !data.is_empty() {
        stream.reserve_capacity(data.len());
        let capacity = poll_fn(|cx| stream.poll_capacity(cx)).await
            .ok_or_else(|| "HTTP/2 send stream closed".to_string())?
            .map_err(|error| error.to_string())?;
        if capacity == 0 {
            continue;
        }
        let length = capacity.min(data.len());
        stream.send_data(data.split_to(length), false)
            .map_err(|error| error.to_string())?;
    }
    Ok(())
}

async fn send_h2_response_body(
    body: Body,
    stream: &mut h2::SendStream<Bytes>,
) -> Result<(), String> {
    let mut body = Box::pin(body);
    loop {
        match poll_fn(|cx| body.as_mut().poll_frame(cx)).await {
            None => {
                stream.send_data(Bytes::new(), true)
                    .map_err(|error| error.to_string())?;
                return Ok(());
            }
            Some(Err(error)) => return Err(error.to_string()),
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => send_h2_data(stream, data).await?,
                Err(frame) => match frame.into_trailers() {
                    Ok(trailers) => {
                        stream.send_trailers(trailers)
                            .map_err(|error| error.to_string())?;
                        return Ok(());
                    }
                    Err(_) => {}
                },
            },
        }
    }
}

async fn handle_admin_h2_stream(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    app: Router,
    remote: SocketAddr,
) {
    let deadline = Instant::now() + Duration::from_secs(10);
    let (parts, request_body) = request.into_parts();
    let mut request = Request::from_parts(parts, Body::new(H2RecvBody::new(request_body)));
    request.extensions_mut().insert(ConnectInfo(remote));

    let mut service = app;
    let response = tokio::time::timeout_at(deadline, async {
        poll_fn(|cx| <Router as Service<Request<Body>>>::poll_ready(&mut service, cx)).await?;
        service.call(request).await
    }).await;

    let response = match response {
        Ok(Ok(response)) => response,
        _ => {
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
            return;
        }
    };

    if Instant::now() >= deadline {
        respond.send_reset(h2::Reason::INTERNAL_ERROR);
        return;
    }

    let (parts, body) = response.into_parts();
    let end_stream = body.is_end_stream();
    let response = Response::from_parts(parts, ());
    let mut send_stream = match respond.send_response(response, end_stream) {
        Ok(stream) => stream,
        Err(_) => return,
    };

    if end_stream {
        return;
    }

    match tokio::time::timeout_at(
        deadline,
        send_h2_response_body(body, &mut send_stream),
    ).await {
        Ok(Ok(())) => {}
        _ => send_stream.send_reset(h2::Reason::INTERNAL_ERROR),
    }
}

async fn serve_admin_h2<T>(
    io: T,
    app: Router,
    remote: SocketAddr,
    cancellation: CancellationToken,
) -> Result<(), String>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = h2::server::Builder::new();
    builder.max_header_list_size(16 * 1024);
    let mut connection = builder.handshake(io).await
        .map_err(|error| format!("HTTP/2 handshake: {error}"))?;

    loop {
        tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            accepted = connection.accept() => match accepted {
                Some(Ok((request, respond))) => {
                    let app = app.clone();
                    tokio::spawn(async move {
                        handle_admin_h2_stream(request, respond, app, remote).await;
                    });
                }
                Some(Err(error)) => return Err(format!("HTTP/2 connection: {error}")),
                None => return Ok(()),
            }
        }
    }
}

async fn serve_admin_api(
    address: SocketAddr,
    certificate: &str,
    key: &str,
    cancellation: CancellationToken,
) -> Result<(), String> {
    let cert_file = File::open(certificate)
        .map_err(|error| format!("admin TLS certificate: {error}"))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certificates = rustls_pemfile::certs(&mut cert_reader)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| format!("admin TLS certificate: {error}"))?;
    let key_file = File::open(key)
        .map_err(|error| format!("admin TLS key: {error}"))?;
    let mut key_reader = BufReader::new(key_file);
    let private_key = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|error| format!("admin TLS key: {error}"))?
        .ok_or_else(|| "admin TLS key: no private key found".to_string())?;
    let mut tls_config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("admin TLS configuration: {error}"))?
        .with_no_client_auth()
        .with_single_cert(certificates, private_key)
        .map_err(|error| format!("admin TLS certificate: {error}"))?;
    tls_config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));
    let listener = tokio::net::TcpListener::bind(address).await
        .map_err(|error| format!("admin HTTPS listen {address}: {error}"))?;
    let app: Router = crate::admin_api::register_admin_api_routes();

    loop {
        let (stream, remote) = tokio::select! {
            _ = cancellation.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted
                .map_err(|error| format!("admin HTTPS accept: {error}"))?,
        };
        let app = app.clone();
        let acceptor = acceptor.clone();
        let cancellation = cancellation.clone();
        tokio::spawn(async move {
            let request_generation = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let timed_stream = TimedTcpStream::new(stream, Arc::clone(&request_generation));
            let mut tls_stream = tokio::select! {
                _ = cancellation.cancelled() => return,
                result = acceptor.accept(timed_stream) => match result {
                    Ok(stream) => stream,
                    Err(error) => {
                        crate::server_log!("[ADMIN API] [ERR] TLS handshake: {error}");
                        return;
                    }
                }
            };
            let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2".as_slice());
            if is_h2 {
                tls_stream.get_mut().0.disable_request_read_timeout();
                tokio::select! {
                    _ = cancellation.cancelled() => {},
                    result = serve_admin_h2(tls_stream, app, remote, cancellation.clone()) => {
                        if let Err(error) = result {
                            crate::server_log!("[ADMIN API] [ERR] connection: {error}");
                        }
                    }
                }
            } else {
                let service = RequestReadTimeoutService::new(
                    app.layer(TimeoutLayer::with_status_code(
                        StatusCode::REQUEST_TIMEOUT,
                        Duration::from_secs(10),
                    ))
                    .layer(axum::Extension(ConnectInfo(remote))),
                    request_generation,
                );
                let mut builder = hyper::server::conn::http1::Builder::new();
                builder
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(5))
                    .max_header_size(16 * 1024)
                    .keep_alive(true);
                tokio::select! {
                    _ = cancellation.cancelled() => {},
                    result = builder.serve_connection(
                        TokioIo::new(HttpWriteTimeoutStream::new(tls_stream)),
                        TowerToHyperService::new(service),
                    ) => {
                        if let Err(error) = result {
                            crate::server_log!("[ADMIN API] [ERR] connection: {error}");
                        }
                    }
                }
            }
        });
    }
}

pub async fn run() -> Result<(), String> {
    let flags = ServerFlags::parse()?;
    let cancellation = CancellationToken::new();
    let cancelled = Arc::new(AtomicBool::new(false));
    let wireguard_ready = Arc::new(AtomicBool::new(false));
    let listener_registry: ListenerRegistry = Arc::new(Mutex::new(Vec::new()));
    let (signal_tx, mut signal_rx) = tokio::sync::mpsc::unbounded_channel();

    #[cfg(unix)]
    {
        let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .map_err(|error| error.to_string())?;
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            .map_err(|error| error.to_string())?;
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|error| error.to_string())?;
        let tx = signal_tx.clone();
        let cancellation = cancellation.clone();
        let cancelled = Arc::clone(&cancelled);
        let wireguard_ready = Arc::clone(&wireguard_ready);
        let listener_registry = Arc::clone(&listener_registry);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = interrupt.recv() => {
                        shutdown_after_signal(
                            Arc::clone(&listener_registry),
                            Arc::clone(&cancelled),
                            cancellation.clone(),
                        ).await;
                    }
                    _ = terminate.recv() => {
                        shutdown_after_signal(
                            Arc::clone(&listener_registry),
                            Arc::clone(&cancelled),
                            cancellation.clone(),
                        ).await;
                    }
                    _ = hangup.recv() => {
                        let _ = tx.send(ServerSignal::Hangup(wireguard_ready.load(Ordering::Acquire)));
                    }
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        let tx = signal_tx.clone();
        let cancellation = cancellation.clone();
        let cancelled = Arc::clone(&cancelled);
        let listener_registry = Arc::clone(&listener_registry);
        tokio::spawn(async move {
            let _keep_alive = tx;
            let _ = tokio::signal::ctrl_c().await;
            shutdown_after_signal(listener_registry, cancelled, cancellation).await;
        });
    }

    drop(signal_tx);

    let main_password = crate::utilities::load_optional_secret(
        &flags.password, &flags.password_file,
    ).map_err(|error| format!("[CONFIG] Пароль владельца: {error}"))?;
    let bot_token = crate::utilities::load_optional_secret(
        &flags.bot_token, &flags.bot_token_file,
    ).map_err(|error| format!("[CONFIG] Telegram Bot Token: {error}"))?;

    crate::server_log!("══════════════════════════════════════════");
    crate::server_log!("   WDTT Server v2 (Multi-User)");
    crate::server_log!("══════════════════════════════════════════");

    crate::server_runtime::init_db(
        &flags.config_dir,
        &main_password,
        &flags.admin,
        &bot_token,
    )?;

    match crate::server_netdiag::load_or_create_diag_secret(&flags.config_dir) {
        Ok(secret) => {
            if let Err(error) = crate::server_netdiag::server_diag().configure(&secret) {
                crate::server_log!("[DIAG] Ключ диагностики: {error}");
            }
        }
        Err(error) => crate::server_log!("[DIAG] Ключ диагностики недоступен: {error}"),
    }
    crate::server_netdiag::server_diag().set_port("dtls", &flags.listen);
    if !flags.listen_direct.is_empty() {
        crate::server_netdiag::server_diag().set_port("direct", &flags.listen_direct);
    }
    if !flags.listen_raw.is_empty() {
        crate::server_netdiag::server_diag().set_port("raw", &flags.listen_raw);
    }

    let running = Arc::new(
        crate::wireguard::start_from_server_runtime(&flags.config_dir, flags.wg_port).await?,
    );
    wireguard_ready.store(true, Ordering::Release);
    if crate::server_runtime::server_wrap_keys().count() == 0 {
        return Err("[WRAP] нет активных паролей для WRAP".into());
    }

    let wg_endpoint = resolve_socket_addr(&format!("127.0.0.1:{}", flags.wg_port))?;
    let dtls_address = resolve_socket_addr(&flags.listen)?;
    let dtls_config = Arc::new(crate::dtls_config::new_server_dtls_config()?);

    let mut listeners = Vec::new();
    let mut accept_threads = Vec::new();
    let connection_threads: ConnectionThreads = Arc::new(Mutex::new(Vec::new()));

    let dtls_listener = Arc::new(
        crate::server_listener::WrappedUdpListener::bind(
            "dtls", dtls_address, crate::server_runtime::server_wrap_keys(),
        ).map_err(|error| format!("[WRAP] {error}"))?,
    );
    register_listener(&listener_registry, Arc::clone(&dtls_listener), &cancelled);
    listeners.push(Arc::clone(&dtls_listener));
    accept_threads.push(spawn_dtls_accept_loop(
        dtls_listener, Arc::clone(&running), dtls_config, flags.dns.clone(),
        wg_endpoint, Arc::clone(&cancelled), Arc::clone(&connection_threads),
    ));

    if !flags.listen_direct.is_empty() {
        let address = resolve_socket_addr(&flags.listen_direct)
            .map_err(|error| format!("[DIRECT] address: {error}"))?;
        let listener = Arc::new(
            crate::server_listener::WrappedUdpListener::bind(
                "direct", address, crate::server_runtime::server_wrap_keys(),
            ).map_err(|error| format!("[DIRECT] {error}"))?,
        );
        crate::server_log!("   DIRECT (no-DTLS): {}", flags.listen_direct);
        register_listener(&listener_registry, Arc::clone(&listener), &cancelled);
        listeners.push(Arc::clone(&listener));
        accept_threads.push(spawn_direct_accept_loop(
            listener, Arc::clone(&running), flags.dns.clone(), wg_endpoint,
            Arc::clone(&cancelled), Arc::clone(&connection_threads),
        ));
    }

    if !flags.listen_raw.is_empty() {
        let router = crate::raw_downlink::new_raw_router()
            .map_err(|error| format!("[RAW] {error}"))?;
        let address = resolve_socket_addr(&flags.listen_raw)
            .map_err(|error| format!("[RAW] address: {error}"))?;
        let listener = Arc::new(
            crate::server_listener::WrappedUdpListener::bind(
                "raw", address, crate::server_runtime::server_wrap_keys(),
            ).map_err(|error| format!("[RAW] {error}"))?,
        );
        crate::server_log!("   RAW (без WireGuard, без DTLS): {}", flags.listen_raw);
        register_listener(&listener_registry, Arc::clone(&listener), &cancelled);
        listeners.push(Arc::clone(&listener));
        accept_threads.push(spawn_raw_accept_loop(
            listener, router, flags.dns.clone(), Arc::clone(&cancelled),
            Arc::clone(&connection_threads),
        ));
    }

    let profile_address = resolve_socket_addr(&flags.listen)?;
    let profile_cancel = cancellation.clone();
    tokio::spawn(async move {
        if let Err(error) = serve_profile_api(profile_address, profile_cancel).await {
            crate::server_log!("[API] [ERR] Ошибка запуска HTTP API: {error}");
        }
    });

    if !flags.admin_listen.is_empty() {
        let token_bytes = std::fs::read(&flags.admin_token_file)
            .map_err(|error| format!("[ADMIN API] токен: {error}"))?;
        let token = String::from_utf8_lossy(&token_bytes).trim().to_owned();
        if token.is_empty() {
            return Err("[ADMIN API] токен пуст".into());
        }
        if flags.admin_cert.is_empty() || flags.admin_key.is_empty() {
            return Err("[ADMIN API] нужны -admin-cert и -admin-key".into());
        }
        crate::admin_api::set_admin_api_token(&token);
        let address = resolve_socket_addr(&flags.admin_listen)?;
        let admin_cancel = cancellation.clone();
        let certificate = flags.admin_cert.clone();
        let key = flags.admin_key.clone();
        tokio::spawn(async move {
            if let Err(error) = serve_admin_api(address, &certificate, &key, admin_cancel).await {
                crate::server_log!("[ADMIN API] [ERR] {error}");
            }
        });
    }

    let stats_task = tokio::spawn(crate::server_stats::stats_loop(
        cancellation.clone(),
        std::path::PathBuf::from(&flags.config_dir),
        Arc::clone(&running),
    ));
    let janitor_running = Arc::clone(&running);
    let janitor_task = tokio::spawn(async move {
        crate::wireguard_auth::expired_password_janitor(&janitor_running).await;
    });
    let bot_task = if !bot_token.is_empty() && !flags.admin.is_empty() {
        let bot_running = Arc::clone(&running);
        let token = bot_token.clone();
        let admin = flags.admin.clone();
        Some(tokio::spawn(async move {
            crate::server_bot::bot_loop(token, admin, bot_running).await;
        }))
    } else {
        None
    };

    crate::server_log!(
        "   DTLS: {} | WG: 127.0.0.1:{} | NAT: {}",
        flags.listen, flags.wg_port, crate::nat::nat_type()
    );
    crate::server_log!(
        "   WRAP: password HKDF + RTP AEAD | keys: {}",
        crate::server_runtime::server_wrap_keys().count()
    );
    crate::server_log!("[SERVER] Готов");

    loop {
        match signal_rx.recv().await {
            None => break,
            Some(ServerSignal::Hangup(false)) => {
                crate::server_log!("[SYS] Получен сигнал SIGHUP. Перезагрузка базы паролей...");
                crate::server_log!("[ERR] WireGuard еще не запущен, пропуск SIGHUP");
            }
            Some(ServerSignal::Hangup(true)) => {
                crate::server_log!("[SYS] Получен сигнал SIGHUP. Перезагрузка базы паролей...");
                match crate::server_runtime::reload_db_with_wg(&running) {
                    Ok(()) => crate::server_log!(
                        "[SYS] База паролей успешно перезагружена! Активных ключей в памяти: {}",
                        crate::server_runtime::server_wrap_keys().count()
                    ),
                    Err(error) => crate::server_log!("[ERR] Ошибка перезагрузки базы паролей: {error}"),
                }
            }
        }
    }

    cancellation.cancel();
    cancelled.store(true, Ordering::Release);
    for listener in &listeners {
        listener.shutdown();
    }
    for thread in accept_threads {
        let _ = thread.join();
    }
    join_connections(&connection_threads);

    stats_task.abort();
    let _ = stats_task.await;
    janitor_task.abort();
    let _ = janitor_task.await;
    if let Some(task) = bot_task {
        task.abort();
        let _ = task.await;
    }

    {
        let mut db = crate::server_runtime::runtime().db.lock().unwrap();
        crate::server_runtime::flush_raw_device_traffic_locked(&mut db);
        let _ = crate::server_runtime::save_db_locked(&db);
    }
    running.stop().await;
    let _ = crate::utilities::run_cmd_silent("ip", &["link", "del", crate::server_core::WG_IFACE_NAME]);
    tokio::time::sleep(Duration::from_secs(2)).await;
    Ok(())
}
