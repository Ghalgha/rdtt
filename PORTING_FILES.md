# Полный список файлов оригинала для переноса в RDTT

Список охватывает исходные реализации, которые требуется перенести в Rust, и сопутствующие файлы, которые требуется перенести без переписывания. Пункты не обозначают текущий статус выполнения.

## Перенести реализацию на Rust

1. `go_client/captcha_v2.go`
1. `go_client/captcha_v2_slider.go`
1. `go_client/creds.go`
1. `go_client/creds_teams.go`
1. `go_client/creds_teams_store.go`
1. `go_client/creds_vkcalls.go`
1. `go_client/dispatcher.go`
1. `go_client/dns_chain.go`
1. `go_client/doh.go`
1. `go_client/errhint.go`
1. `go_client/flow_pin.go`
1. `go_client/group.go`
1. `go_client/listen.go`
1. `go_client/liveness.go`
1. `go_client/main.go`
1. `go_client/namegen.go`
1. `go_client/netdiag.go`
1. `go_client/obfs.go`
1. `go_client/profiles.go`
1. `go_client/protocol.go`
1. `go_client/raw_diag.go`
1. `go_client/rtp_streams.go`
1. `go_client/session.go`
1. `go_client/socks5.go`
1. `go_client/socks_wg.go`
1. `go_client/stats.go`
1. `go_client/tun_fd.go`
1. `go_client/turn_endpoint.go`
1. `go_client/vk_account.go`
1. `go_client/vk_anon_disabled.go`
1. `go_client/wrap.go`
1. `server/admin_api.go`
1. `server/bot_links.go`
1. `server/buffers.go`
1. `server/connections.go`
1. `server/core.go`
1. `server/database_bot.go`
1. `server/keys.go`
1. `server/main.go`
1. `server/nat.go`
1. `server/netdiag.go`
1. `server/obfs.go`
1. `server/optimization.go`
1. `server/profile_api.go`
1. `server/raw.go`
1. `server/rtp_streams.go`
1. `server/statistics.go`
1. `server/utilities.go`
1. `server/wireguard.go`
1. `app/src/main/java/com/wdtt/client/HashCheckHelper.kt`
1. `app/src/main/java/com/wdtt/client/network/AppDnsResolver.kt`
1. `app/src/main/java/com/wdtt/client/network/GoDnsProbe.kt`
1. `app/src/main/java/com/wdtt/client/network/PeerAddress.kt`
1. `app/src/main/java/com/wdtt/client/network/PingHelper.kt`
1. `app/src/main/java/com/wdtt/client/network/ProfileDiagnostics.kt`
1. `app/src/main/java/com/wdtt/client/profiles/SubscriptionImport.kt`
1. `app/src/main/java/com/wdtt/client/servers/AdminApiClient.kt`
1. `app/src/main/java/com/wdtt/client/settings/BypassRoutes.kt`
1. `app/src/main/java/com/wdtt/client/settings/BypassShare.kt`
1. `app/src/main/java/com/wdtt/client/settings/SettingsStore.kt`
1. `app/src/main/java/com/wdtt/client/tunnel/ConnectionDiagnostics.kt`
1. `app/src/main/java/com/wdtt/client/tunnel/ConnectionPipeline.kt`
1. `app/src/main/java/com/wdtt/client/tunnel/FullTunnelConfig.kt`
1. `app/src/main/java/com/wdtt/client/ui/deploy/DeployTab.kt`
1. `app/src/main/java/com/wdtt/client/vk/UserAgentGenerator.kt`
1. `app/src/main/java/com/wdtt/client/vk/VkAccountInfo.kt`
1. `app/src/main/java/com/wdtt/client/vk/VkApiJoin.kt`
1. `app/src/main/java/com/wdtt/client/vk/VkCallHashGenerator.kt`
1. `app/src/main/java/com/wdtt/client/vk/VkCallLiveness.kt`
1. `app/src/main/java/com/wdtt/client/vk/VkCaptchaProfile.kt`

## Перенести без переписывания

1. `app/src/main/assets/deploy.sh`

## Исключения

- `app/src/main/java/com/wdtt/client/update/AppUpdate.kt` — временно исключён по решению пользователя.
- Android UI, Android lifecycle/services, WebView, Keystore, DataStore, ресурсы Android и Gradle/CI-инфраструктура не являются файлами для переноса в Rust-проект; Android-платформенные обязанности не переписываются механически в Rust.
- Go/Kotlin тестовые файлы не включены как файлы приложения; их проверки должны быть представлены Rust-тестами при переносе соответствующей реализации.
- Документация и исследовательские артефакты из `docs/` не являются исполняемой частью приложения и не включены.
