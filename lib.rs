#[macro_export]
macro_rules! server_log {
    ($($argument:tt)*) => {
        $crate::utilities::server_log(format_args!($($argument)*))
    };
}

pub mod obfs;
pub mod rtp_streams;
pub mod wrap;
pub mod protocol;
pub mod turn_endpoint;
pub mod turn_tcp_conn;
pub mod turn_stun;
pub mod turn_transaction;
pub mod turn_client;
pub mod turn_session;
pub mod dtls_transport;
pub mod session;

pub const WRAP_KEY_LEN: usize = 32;
pub mod server_keys;
pub mod admin_api;
pub mod admin_api_client;
pub mod app_version;
pub mod connection_pipeline;
pub mod deploy_helpers;
pub mod server_bot;
pub mod server_main;
pub mod server_core;
pub mod socks_wg;
pub mod socks_netstack;
pub mod wrap_key_store;
pub mod server_db;
pub mod doh;
pub mod dns_chain;
pub mod errhint;
pub mod vk_anon_disabled;
pub mod profiles;
pub mod namegen;
pub mod stats;
pub mod raw_diag;
pub mod raw_downlink;
pub mod creds_teams_store;
pub mod flow_pin;
pub mod listen;
pub mod liveness;
#[cfg(unix)]
pub mod tun_fd;
pub mod group;
pub mod dispatcher;
pub mod utilities;
pub mod buffers;
pub mod optimization;
pub mod bot_links;
pub mod full_tunnel_config;
pub mod bypass_routes;
pub mod bypass_share;
pub mod connection_diagnostics;
pub mod subscription_import;
pub mod go_dns_probe;
pub mod peer_address;
pub mod vk_captcha_webview_ua;
pub mod vk_captcha_profile;
pub mod captcha_mode;
pub mod socks5_policy;
pub mod user_agent_generator;
pub mod ended_calls;
pub mod nat;
pub mod wireguard_config;
pub mod vk_account;
pub mod server_stats;
pub mod settings_helpers;
pub mod profile_api;
pub mod profile_http;
pub mod credential_connections;
pub mod server_obfs;
pub mod vk_call_liveness;
pub mod creds_teams;
pub mod server_netdiag;
pub mod server_runtime;
pub mod raw_connection;
pub mod vk_calls;
pub mod vk_api_join;
pub mod vk_account_info;
pub mod credentials;
pub mod captcha_v2_slider;
pub mod captcha_v2;
pub mod wireguard;
pub mod wireguard_auth;
pub mod server_connections;
pub mod server_listener;
pub mod server_dtls;
pub mod dtls_config;
pub mod client_main;

#[cfg(test)]
mod client_diag_test_harness;
