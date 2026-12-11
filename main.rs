use rdtt::{
    client_main,
    creds_teams_store,
    dispatcher::{Dispatcher, PacketConn},
    group::{self, WorkerGroupArgs},
    listen,
    turn_endpoint::{self, TurnParams},
};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::AtomicI32;
use std::sync::{Arc, mpsc as std_mpsc};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Args {
    values: BTreeMap<String, String>,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let boolean = [
            "ping-only", "check-hashes", "socks-auth", "notls", "turn-tcp",
            "diag", "diag-auto", "help", "h",
        ];
        let known = [
            "turn", "port", "listen", "vk", "peer", "n", "account-per-hash",
            "ping-only", "device-id", "password", "captcha-mode", "vk-auth",
            "vk-anon-path", "vk-creds-file", "go-dns", "dns-fallback", "obfs",
            "teams-cache", "check-hashes", "mode", "socks", "socks-auth",
            "socks-user", "socks-pass", "notls", "turn-tcp", "turn-transport",
            "tun-fd-sock", "diag", "diag-key", "diag-ports", "diag-auto",
            "diag-trigger", "help", "h",
        ];
        let mut result = Self::default();
        let mut args = std::env::args().skip(1);
        while let Some(raw) = args.next() {
            if raw == "--" || raw == "-" || !raw.starts_with('-') {
                break;
            }
            let mut name = &raw[1..];
            if let Some(rest) = name.strip_prefix('-') {
                name = rest;
            }
            if name.is_empty() {
                return Err(format!("invalid argument {raw:?}"));
            }
            let (key, value) = if let Some((key, value)) = name.split_once('=') {
                (key, value.to_owned())
            } else if boolean.contains(&name) {
                (name, "true".to_owned())
            } else {
                let value = args.next().ok_or_else(|| format!("missing value for -{name}"))?;
                (name, value)
            };
            if !known.contains(&key) {
                return Err(format!("unknown flag -{key}"));
            }
            let key = if key == "h" { "help" } else { key };
            result.values.insert(key.to_owned(), value);
        }
        Ok(result)
    }

    fn get(&self, key: &str, default: &str) -> String {
        self.values.get(key).cloned().unwrap_or_else(|| default.to_owned())
    }

    fn boolean(&self, key: &str, default: bool) -> Result<bool, String> {
        match self.values.get(key).map(String::as_str) {
            None => Ok(default),
            Some("1" | "t" | "T" | "true" | "TRUE" | "True") => Ok(true),
            Some("0" | "f" | "F" | "false" | "FALSE" | "False") => Ok(false),
            Some(value) => Err(format!("invalid boolean -{key}={value}")),
        }
    }

    fn number<T: std::str::FromStr>(&self, key: &str, default: &str) -> Result<T, String> {
        self.get(key, default).parse().map_err(|_| format!("invalid -{key} value"))
    }
}

fn add_default_wireguard_mtu(config: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(config);
    if text.contains("MTU =") {
        return config.to_vec();
    }

    let mut lines = Vec::new();
    for line in text.split('\n') {
        lines.push(line);
        if line.trim() == "[Interface]" {
            lines.push("MTU = 1280");
        }
    }
    lines.join("\n").into_bytes()
}

fn write_wireguard_config(contents: &[u8]) -> std::io::Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open("wg-turn.conf")?;
    file.write_all(contents)
}

fn usage() {
    println!("rdtt client options:");
    println!("  -peer host:port -vk HASHES -password PASSWORD");
    println!("  -turn HOSTS -port PORT -listen ADDRESS -n WORKERS");
    println!("  -mode vpn|socks|rawtun -notls -turn-transport udp|tcp");
    println!("  -ping-only -check-hashes -diag -diag-key TOKEN -diag-ports PORTS");
}

fn resolve_peer(cancellation: &CancellationToken, value: &str) -> Result<SocketAddr, String> {
    let (host, port) = turn_endpoint::split_host_port_default(value, "")
        .map_err(|error| format!("peer address: {error}"))?;
    let port = port.parse::<u16>()
        .map_err(|error| format!("peer port: {error}"))?;
    rdtt::dns_chain::resolve_host_port(cancellation, &host, port)
        .map_err(|error| error.to_string())?
        .into_iter().next()
        .ok_or_else(|| format!("peer address did not resolve: {value}"))
}

fn normalize_obfs(value: &str) -> String {
    match value.trim().to_ascii_lowercase().as_str() {
        "video" => "video".to_owned(),
        "unified" => "unified".to_owned(),
        _ => "audio".to_owned(),
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse()?;
    if args.boolean("help", false)? {
        usage();
        return Ok(());
    }

    let cancellation = CancellationToken::new();
    let stdin_pause = Arc::new(AtomicI32::new(0));
    let _stdin = client_main::spawn_stdin_handler(
        Arc::clone(&stdin_pause),
        cancellation.clone(),
    );

    let signal_cancel = cancellation.clone();
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut interrupt = match signal(SignalKind::interrupt()) {
                Ok(signal) => signal,
                Err(error) => {
                    eprintln!("[КЛИЕНТ] Не удалось подписаться на SIGINT: {error}");
                    let _ = tokio::signal::ctrl_c().await;
                    signal_cancel.cancel();
                    let _ = tokio::signal::ctrl_c().await;
                    std::process::exit(1);
                }
            };
            let mut terminate = match signal(SignalKind::terminate()) {
                Ok(signal) => Some(signal),
                Err(error) => {
                    eprintln!("[КЛИЕНТ] Не удалось подписаться на SIGTERM: {error}");
                    None
                }
            };
            tokio::select! {
                _ = interrupt.recv() => eprintln!("[КЛИЕНТ] Сигнал SIGINT, завершаю..."),
                _ = async {
                    if let Some(signal) = terminate.as_mut() {
                        signal.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => eprintln!("[КЛИЕНТ] Сигнал SIGTERM, завершаю..."),
            }
            signal_cancel.cancel();
            tokio::select! {
                _ = interrupt.recv() => eprintln!("[КЛИЕНТ] Повторный SIGINT, принудительный выход"),
                _ = async {
                    if let Some(signal) = terminate.as_mut() {
                        signal.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => eprintln!("[КЛИЕНТ] Повторный SIGTERM, принудительный выход"),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
            signal_cancel.cancel();
            let _ = tokio::signal::ctrl_c().await;
        }
        std::process::exit(1);
    });

    let active_mode = match args.get("mode", "vpn").trim().to_ascii_lowercase().as_str() {
        "rawtun" => "rawtun",
        "socks" => "socks",
        _ => "vpn",
    };
    let socks_mode = active_mode == "socks";
    let socks_auth = args.boolean("socks-auth", false)?;
    let socks_user = args.get("socks-user", "");
    let socks_password = args.get("socks-pass", "");
    if socks_mode && socks_auth {
        if socks_user.is_empty() || socks_password.is_empty() {
            return Err("[SOCKS] Для авторизации нужны логин и пароль".to_owned());
        }
        if socks_user.as_bytes().len() > 255 || socks_password.as_bytes().len() > 255 {
            return Err("[SOCKS] Логин и пароль должны быть не длиннее 255 байт".to_owned());
        }
    }
    let socks_addr = args.get("socks", "127.0.0.1:1080");

    let network_dns = rdtt::dns_chain::parse_dns_fallback(&args.get("dns-fallback", ""));
    let _dns_chain = rdtt::dns_chain::setup_global_resolver(&args.get("go-dns", "yandex"), &network_dns);

    let auth_mode = rdtt::vk_account::set_vk_auth_mode(&args.get("vk-auth", "anonymous"));
    let anon_path = rdtt::vk_account::set_vk_anon_path(&args.get("vk-anon-path", "vkcalls"));
    let captcha_mode = rdtt::captcha_mode::set_captcha_mode(&args.get("captcha-mode", "auto"));
    let creds_file = args.get("vk-creds-file", "");
    if !creds_file.is_empty() {
        rdtt::vk_account::load_vk_creds_file(&creds_file)?;
    }
    let teams_cache = args.get("teams-cache", "");
    if auth_mode == rdtt::vk_account::VK_AUTH_MODE_TEAMS {
        creds_teams_store::set_teams_cache_file(&teams_cache);
    }

    let mut hashes = client_main::parse_hashes(&args.get("vk", ""));
    if auth_mode == rdtt::vk_account::VK_AUTH_MODE_TEAMS {
        hashes = vec![rdtt::creds_teams::TEAMS_LINK_PLACEHOLDER.to_owned()];
    }

    if args.boolean("check-hashes", false)? {
        if hashes.is_empty() {
            return Err("[CHECK] Нужен -vk со списком хешей".to_owned());
        }
        eprintln!("[КЛИЕНТ] Вход VK: {auth_mode}; капча: {captcha_mode}");
        if auth_mode == "anonymous" {
            eprintln!("[КЛИЕНТ] VK anon path: {anon_path}");
        }
        client_main::run_hash_checks(&cancellation, &hashes, {
            let token = cancellation.clone();
            move |link, stream_id| {
                let token = token.clone();
                async move { client_main::fetch_turn_credentials(token, link, stream_id).await }
            }
        }).await;
        return Ok(());
    }

    let peer_text = args.get("peer", "");
    if peer_text.is_empty() {
        return Err("[КЛИЕНТ] Нужен -peer".to_owned());
    }
    if hashes.is_empty() {
        return Err("[КЛИЕНТ] Нужен -vk".to_owned());
    }
    let peer = resolve_peer(&cancellation, &peer_text)?;
    let password = args.get("password", "");
    if password.is_empty() {
        return Err("[КЛИЕНТ] Нужен -password: WRAP key выводится из пароля подключения".to_owned());
    }
    let wrap_key = rdtt::wrap::derive_wrap_key(&password)?;

    let turn_transport_arg = args.get("turn-transport", "");
    let transport = if turn_transport_arg.trim().is_empty() && args.boolean("turn-tcp", false)? {
        rdtt::turn_endpoint::TURN_TRANSPORT_TCP
    } else {
        turn_endpoint::normalize_turn_transport(&turn_transport_arg)
    };
    let params = TurnParams {
        port: args.get("port", ""),
        hosts: turn_endpoint::parse_turn_hosts(&args.get("turn", "")),
        hashes: hashes.clone(),
        wrap_key: wrap_key.to_vec(),
        obfs_mode: normalize_obfs(&args.get("obfs", "audio")),
        no_dtls: args.boolean("notls", false)?,
        raw_mode: active_mode == "rawtun",
        transport: transport.to_owned(),
    };

    let diag_secret = match client_main::parse_diag_token(&args.get("diag-key", "")) {
        Ok(secret) => secret,
        Err(error) => {
            eprintln!("[ДИАГ] {error} — проверка будет без ключа сервера");
            None
        }
    };
    let diag_ports = client_main::parse_client_diag_ports(&args.get("diag-ports", ""));
    let diag_only = args.boolean("diag", false)?;
    let ping_only = args.boolean("ping-only", false)?;
    let device_id = args.get("device-id", "unknown");

    if diag_only {
        let verdict = client_main::run_client_diagnostics(
            &cancellation, params, peer, &hashes[0], 100, &password,
            diag_secret, &device_id, diag_ports, "manual", None,
        ).await;
        if verdict.severity == "error" {
            std::process::exit(2);
        }
        return Ok(());
    }

    if ping_only {
        let mut last_error = String::new();
        for (index, link) in hashes.iter().enumerate() {
            match client_main::run_ping(
                &cancellation, params.clone(), peer, link, 999,
            ).await {
                Ok(rtt) => {
                    println!("PING_RESULT|{rtt}");
                    return Ok(());
                }
                Err(error) => last_error = format!("RunPing hash {index}: {error}"),
            }
        }
        println!("PING_ERROR|All hashes failed. Last error: {last_error}");
        std::process::exit(1);
    }

    let listen_addr = args.get("listen", "127.0.0.1:9000");
    let local_port = listen_addr.rsplit_once(':').map(|(_, port)| port.to_owned())
        .filter(|port| !port.is_empty()).unwrap_or_else(|| "9000".to_owned());
    let local_socket = if active_mode == "rawtun" {
        None
    } else {
        let socket = listen::listen_udp(&listen_addr).map_err(|error| {
            format!("[КЛИЕНТ] Ошибка слушателя {listen_addr}: {error}")
        })?;
        let socket_ref = socket2::SockRef::from(&socket);
        let _ = socket_ref.set_recv_buffer_size(625 * 1024);
        let _ = socket_ref.set_send_buffer_size(625 * 1024);
        Some(Arc::new(socket))
    };

    let requested_workers = args.number::<usize>("n", "9")?.min(162);
    let account_mode = auth_mode == "account";
    let (worker_count, group_size) = if account_mode {
        group::account_worker_plan(
            requested_workers,
            args.number::<i32>("account-per-hash", "8")?,
            hashes.len(),
        )
    } else {
        let count = requested_workers.max(group::WORKERS_PER_GROUP);
        let count = (count / group::WORKERS_PER_GROUP) * group::WORKERS_PER_GROUP;
        (count, group::WORKERS_PER_GROUP)
    };
    let group_count = worker_count.div_ceil(group_size);

    eprintln!("[КЛИЕНТ] Вход VK: {auth_mode}");
    if auth_mode == "anonymous" {
        eprintln!("[КЛИЕНТ] VK anon path: {anon_path}");
    }
    eprintln!("[КЛИЕНТ] Капча: {captcha_mode}");
    eprintln!("[КЛИЕНТ] Воркеров: {worker_count} (групп: {group_count}, по {group_size})");
    eprintln!("[КЛИЕНТ] Хешей: {}", hashes.len());
    eprintln!("[КЛИЕНТ] Слушаю {listen_addr}, сервер {peer_text}");
    eprintln!("[КЛИЕНТ] Режим: {active_mode}");
    if socks_mode {
        eprintln!("[КЛИЕНТ] SOCKS5: {socks_addr}");
        if socks_auth {
            eprintln!("[КЛИЕНТ] SOCKS5: авторизация по логину и паролю включена");
        }
    }
    eprintln!("[КЛИЕНТ] TURN-транспорт: {}", params.transport.to_uppercase());
    eprintln!("[КЛИЕНТ] Device ID: {device_id}");
    eprintln!("[WRAP] RTP AEAD, ключ из пароля профиля");

    let stats = Arc::new(rdtt::stats::Stats::new());
    let (stats_shutdown_tx, stats_shutdown_rx) = std_mpsc::channel();
    let stats_thread = {
        let stats = Arc::clone(&stats);
        std::thread::Builder::new().name("client-stats".to_owned())
            .spawn(move || stats.run_loop(stats_shutdown_rx))
            .map_err(|error| error.to_string())?
    };
    let stats_cancel = cancellation.clone();
    tokio::spawn(async move {
        stats_cancel.cancelled().await;
        let _ = stats_shutdown_tx.send(());
    });

    let dispatcher = if active_mode == "rawtun" {
        Dispatcher::new_pending_tun(Arc::clone(&stats))
    } else {
        let local: Arc<dyn PacketConn> = local_socket.as_ref().unwrap().clone();
        Dispatcher::new(local, Arc::clone(&stats))
    };

    let tunnel_receiving: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(client_main::tunnel_receiving_recently);
    let _watchdog = client_main::spawn_client_diag_watchdog(
        cancellation.clone(),
        Arc::clone(&stats),
        Arc::clone(&stdin_pause),
        args.boolean("diag-auto", true)?,
        args.get("diag-trigger", ""),
        params.clone(),
        peer,
        hashes[0].clone(),
        100,
        password.clone(),
        diag_secret,
        device_id.clone(),
        diag_ports,
        Some(tunnel_receiving),
    );

    let (config_tx, mut config_rx) = mpsc::channel::<Vec<u8>>(1);
    let config_dispatcher = Arc::clone(&dispatcher);
    let config_cancellation = cancellation.clone();
    let socks_cancellation = config_cancellation.clone();
    let tun_fd_sock = args.get("tun-fd-sock", "");
    let config_task = tokio::spawn(async move {
        let Some(config) = config_rx.recv().await else { return };
        if let Some(raw) = config.strip_prefix(b"RAWCONF:") {
            let fields: Vec<&[u8]> = raw.split(|byte| *byte == b'|').collect();
            if fields.len() != 3 {
                eprintln!("[RAW] Некорректный RAWCONF: {:?}", String::from_utf8_lossy(&config));
                return;
            }
            println!("{}", String::from_utf8_lossy(&config));
            #[cfg(unix)]
            {
                if tun_fd_sock.is_empty() {
                    eprintln!("[RAW] Ошибка: -tun-fd-sock не указан");
                    return;
                }
                let mut attempt = 0;
                loop {
                    if config_cancellation.is_cancelled() { return; }
                    attempt += 1;
                    let path = tun_fd_sock.clone();
                    let result = tokio::task::spawn_blocking(move || rdtt::tun_fd::recv_tun_fd(&path)).await;
                    match result {
                        Ok(Ok(file)) => {
                            config_dispatcher.attach_tun(Arc::new(file));
                            eprintln!("[RAW] TUN подключён, трафик пошёл");
                            return;
                        }
                        Ok(Err(error)) => eprintln!("[RAW] recvTunFD попытка #{attempt} неудачна: {error} (повтор через 200мс)"),
                        Err(error) => eprintln!("[RAW] recvTunFD task попытка #{attempt}: {error}"),
                    }
                    tokio::select! {
                        _ = config_cancellation.cancelled() => return,
                        _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                    }
                }
            }
            #[cfg(not(unix))]
            eprintln!("[RAW] Получение TUN fd доступно только на Unix");
            return;
        }

        let final_config = add_default_wireguard_mtu(&config);
        println!("{}", String::from_utf8_lossy(&final_config));
        let mut config_file = final_config.clone();
        config_file.push(b'\n');
        if let Err(error) = write_wireguard_config(&config_file) {
            eprintln!("[КОНФИГ] Ошибка сохранения: {error}");
        } else {
            eprintln!("[КОНФИГ] Сохранён в wg-turn.conf");
        }

        if socks_mode {
            if let Err(error) = rdtt::socks_wg::run_socks5_server(
                &String::from_utf8_lossy(&final_config),
                &socks_addr,
                socks_auth,
                &socks_user,
                &socks_password,
                socks_cancellation,
            ).await {
                eprintln!("[SOCKS] Сервер остановлен: {error}");
            }
        }
    });

    if auth_mode == rdtt::vk_account::VK_AUTH_MODE_TEAMS {
        creds_teams_store::enable_teams_use_tracking();
    }

    let pause_flag = stdin_pause;
    let mut groups = JoinSet::new();
    let mut previous_ready: Option<oneshot::Receiver<()>> = None;
    let mut next_worker_id = 1usize;
    for group_index in 0..group_count {
        let start = group_index * group_size;
        let end = (start + group_size).min(worker_count);
        let worker_ids: Vec<usize> = (start..end).map(|_| {
            let id = next_worker_id;
            next_worker_id += 1;
            id
        }).collect();

        let wait_ready = previous_ready.take();
        let (signal_ready, signal_receiver) = if group_index + 1 < group_count {
            let (sender, receiver) = oneshot::channel();
            (Some(sender), Some(receiver))
        } else {
            (None, None)
        };
        previous_ready = signal_receiver;

        let args = WorkerGroupArgs {
            cancellation: cancellation.clone(),
            group_id: (group_index + 1) as i64,
            hash_index: group_index,
            params: params.clone(),
            peer,
            dispatcher: Arc::clone(&dispatcher),
            local_port: local_port.clone(),
            get_config: group_index == 0,
            config_channel: if group_index == 0 { Some(config_tx.clone()) } else { None },
            worker_ids,
            pause_flag: Arc::clone(&pause_flag),
            device_id: device_id.clone(),
            password: password.clone(),
            stats: Arc::clone(&stats),
            wait_ready,
            signal_ready,
        };
        let fetch_cancellation = cancellation.clone();
        groups.spawn(async move {
            let fetch = move |link: String, stream_id: i64| {
                let cancellation = fetch_cancellation.clone();
                async move {
                    client_main::fetch_turn_credentials(cancellation, link, stream_id).await
                }
            };
            if let Err(error) = group::run_worker_group(args, fetch).await {
                eprintln!("[ГРУППА] {error}");
            }
        });
    }

    while groups.join_next().await.is_some() {}
    cancellation.cancel();
    drop(config_tx);
    let _ = tokio::time::timeout(Duration::from_secs(1), config_task).await;
    dispatcher.shutdown();
    let _ = stats_thread.join();
    eprintln!("[КЛИЕНТ] Все воркеры завершены");
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
