# Полный перечень файлов оригинала для переноса в RDTT

Перечень составлен по полному дереву исходного репозитория `SpaceNeuroX/proxy-turn-vk-android` (194 файла). Включены исходники, Android/Kotlin-компоненты, ресурсы, тесты, документация, скрипты и конфигурация. Наличие файла в списке не означает, что он уже перенесён.

## Реализации Go, подлежащие переносу на Rust

1. `go_client/captcha_v2.go`
2. `go_client/captcha_v2_slider.go`
3. `go_client/creds.go`
4. `go_client/creds_teams.go`
5. `go_client/creds_teams_store.go`
6. `go_client/creds_vkcalls.go`
7. `go_client/dispatcher.go`
8. `go_client/dns_chain.go`
9. `go_client/doh.go`
10. `go_client/errhint.go`
11. `go_client/flow_pin.go`
12. `go_client/group.go`
13. `go_client/listen.go`
14. `go_client/liveness.go`
15. `go_client/main.go`
16. `go_client/namegen.go`
17. `go_client/netdiag.go`
18. `go_client/obfs.go`
19. `go_client/profiles.go`
20. `go_client/protocol.go`
21. `go_client/raw_diag.go`
22. `go_client/rtp_streams.go`
23. `go_client/session.go`
24. `go_client/socks5.go`
25. `go_client/socks_wg.go`
26. `go_client/stats.go`
27. `go_client/tun_fd.go`
28. `go_client/turn_endpoint.go`
29. `go_client/vk_account.go`
30. `go_client/vk_anon_disabled.go`
31. `go_client/wrap.go`
32. `server/admin_api.go`
33. `server/bot_links.go`
34. `server/buffers.go`
35. `server/connections.go`
36. `server/core.go`
37. `server/database_bot.go`
38. `server/keys.go`
39. `server/main.go`
40. `server/nat.go`
41. `server/netdiag.go`
42. `server/obfs.go`
43. `server/optimization.go`
44. `server/profile_api.go`
45. `server/raw.go`
46. `server/rtp_streams.go`
47. `server/statistics.go`
48. `server/utilities.go`
49. `server/wireguard.go`

## Исходники Android/Kotlin, подлежащие переносу без переписывания

50. `app/src/main/java/com/wdtt/client/AppLinks.kt`
51. `app/src/main/java/com/wdtt/client/AppShortcuts.kt`
52. `app/src/main/java/com/wdtt/client/HashCheckHelper.kt`
53. `app/src/main/java/com/wdtt/client/MainActivity.kt`
54. `app/src/main/java/com/wdtt/client/NotificationHelper.kt`
55. `app/src/main/java/com/wdtt/client/QuickToggleTileService.kt`
56. `app/src/main/java/com/wdtt/client/Theme.kt`
57. `app/src/main/java/com/wdtt/client/TunnelWidgetProvider.kt`
58. `app/src/main/java/com/wdtt/client/VpnPermissionActivity.kt`
59. `app/src/main/java/com/wdtt/client/WdttApplication.kt`
60. `app/src/main/java/com/wdtt/client/network/AppDnsResolver.kt`
61. `app/src/main/java/com/wdtt/client/network/GoDnsProbe.kt`
62. `app/src/main/java/com/wdtt/client/network/NetworkDns.kt`
63. `app/src/main/java/com/wdtt/client/network/PeerAddress.kt`
64. `app/src/main/java/com/wdtt/client/network/PingHelper.kt`
65. `app/src/main/java/com/wdtt/client/network/ProfileDiagnostics.kt`
66. `app/src/main/java/com/wdtt/client/profiles/ProfilesStore.kt`
67. `app/src/main/java/com/wdtt/client/profiles/SubscriptionImport.kt`
68. `app/src/main/java/com/wdtt/client/security/SecureStringStore.kt`
69. `app/src/main/java/com/wdtt/client/servers/AdminApiClient.kt`
70. `app/src/main/java/com/wdtt/client/servers/DeployManager.kt`
71. `app/src/main/java/com/wdtt/client/servers/ServersStore.kt`
72. `app/src/main/java/com/wdtt/client/settings/BypassRoutes.kt`
73. `app/src/main/java/com/wdtt/client/settings/BypassShare.kt`
74. `app/src/main/java/com/wdtt/client/settings/SettingsStore.kt`
75. `app/src/main/java/com/wdtt/client/tunnel/ConnectionDiagnostics.kt`
76. `app/src/main/java/com/wdtt/client/tunnel/ConnectionPipeline.kt`
77. `app/src/main/java/com/wdtt/client/tunnel/FullTunnelConfig.kt`
78. `app/src/main/java/com/wdtt/client/tunnel/RawTunEngine.kt`
79. `app/src/main/java/com/wdtt/client/tunnel/RawTunVpnService.kt`
80. `app/src/main/java/com/wdtt/client/tunnel/TunFdBridge.kt`
81. `app/src/main/java/com/wdtt/client/tunnel/TunnelControl.kt`
82. `app/src/main/java/com/wdtt/client/tunnel/TunnelManager.kt`
83. `app/src/main/java/com/wdtt/client/tunnel/TunnelService.kt`
84. `app/src/main/java/com/wdtt/client/tunnel/WireGuardHelper.kt`
85. `app/src/main/java/com/wdtt/client/ui/EndedCallsDialog.kt`
86. `app/src/main/java/com/wdtt/client/ui/SupportNoticeDialog.kt`
87. `app/src/main/java/com/wdtt/client/ui/VkAnonDisabledDialog.kt`
88. `app/src/main/java/com/wdtt/client/ui/admin/AdminTab.kt`
89. `app/src/main/java/com/wdtt/client/ui/components/AppSectionCard.kt`
90. `app/src/main/java/com/wdtt/client/ui/components/AppUpdateDialog.kt`
91. `app/src/main/java/com/wdtt/client/ui/deploy/DeployTab.kt`
92. `app/src/main/java/com/wdtt/client/ui/diagnostics/DiagnosticsUi.kt`
93. `app/src/main/java/com/wdtt/client/ui/exceptions/ExceptionsTab.kt`
94. `app/src/main/java/com/wdtt/client/ui/logs/LogsTab.kt`
95. `app/src/main/java/com/wdtt/client/ui/profiles/ExportProfileSheet.kt`
96. `app/src/main/java/com/wdtt/client/ui/profiles/GroupManagementDialog.kt`
97. `app/src/main/java/com/wdtt/client/ui/profiles/MoveToGroupDialog.kt`
98. `app/src/main/java/com/wdtt/client/ui/profiles/ProfilesTab.kt`
99. `app/src/main/java/com/wdtt/client/ui/profiles/SubscriptionsSheet.kt`
100. `app/src/main/java/com/wdtt/client/ui/servers/ServersTab.kt`
101. `app/src/main/java/com/wdtt/client/ui/settings/ConnectionModeSwitch.kt`
102. `app/src/main/java/com/wdtt/client/ui/settings/SettingsTab.kt`
103. `app/src/main/java/com/wdtt/client/update/AppUpdate.kt`
104. `app/src/main/java/com/wdtt/client/vk/CaptchaWebViewManager.kt`
105. `app/src/main/java/com/wdtt/client/vk/ManlCaptchaWebViewManager.kt`
106. `app/src/main/java/com/wdtt/client/vk/UserAgentGenerator.kt`
107. `app/src/main/java/com/wdtt/client/vk/VkAccountInfo.kt`
108. `app/src/main/java/com/wdtt/client/vk/VkAccountSetup.kt`
109. `app/src/main/java/com/wdtt/client/vk/VkApiJoin.kt`
110. `app/src/main/java/com/wdtt/client/vk/VkAuthWebViewManager.kt`
111. `app/src/main/java/com/wdtt/client/vk/VkCallHashGenerator.kt`
112. `app/src/main/java/com/wdtt/client/vk/VkCallLiveness.kt`
113. `app/src/main/java/com/wdtt/client/vk/VkCaptchaProfile.kt`
114. `app/src/main/java/com/wdtt/client/vk/VkCaptchaWebViewUa.kt`
115. `app/src/main/java/com/wdtt/client/vk/VkWebViewCookies.kt`

## Ресурсы и манифест приложения

116. `app/src/main/AndroidManifest.xml`
117. `app/src/main/assets/deploy.sh`
118. `app/src/main/res/drawable-xxhdpi/ic_tile_custom.png`
119. `app/src/main/res/drawable/ic_launcher_background.xml`
120. `app/src/main/res/drawable/ic_shortcut_start.xml`
121. `app/src/main/res/drawable/ic_shortcut_stop.xml`
122. `app/src/main/res/drawable/ic_stat_connected.xml`
123. `app/src/main/res/drawable/ic_stop.xml`
124. `app/src/main/res/drawable/tunnel_widget_background.xml`
125. `app/src/main/res/drawable/widget_dot_gray.xml`
126. `app/src/main/res/drawable/widget_dot_green.xml`
127. `app/src/main/res/font/inter_bold.ttf`
128. `app/src/main/res/font/inter_medium.ttf`
129. `app/src/main/res/font/inter_regular.ttf`
130. `app/src/main/res/font/inter_semibold.ttf`
131. `app/src/main/res/layout/tunnel_widget.xml`
132. `app/src/main/res/mipmap-anydpi-v26/ic_launcher.xml`
133. `app/src/main/res/mipmap-anydpi-v26/ic_launcher_round.xml`
134. `app/src/main/res/mipmap-hdpi/ic_launcher.webp`
135. `app/src/main/res/mipmap-hdpi/ic_launcher_foreground.webp`
136. `app/src/main/res/mipmap-hdpi/ic_launcher_round.webp`
137. `app/src/main/res/mipmap-mdpi/ic_launcher.webp`
138. `app/src/main/res/mipmap-mdpi/ic_launcher_foreground.webp`
139. `app/src/main/res/mipmap-mdpi/ic_launcher_round.webp`
140. `app/src/main/res/mipmap-xhdpi/ic_launcher.webp`
141. `app/src/main/res/mipmap-xhdpi/ic_launcher_foreground.webp`
142. `app/src/main/res/mipmap-xhdpi/ic_launcher_round.webp`
143. `app/src/main/res/mipmap-xxhdpi/ic_launcher.webp`
144. `app/src/main/res/mipmap-xxhdpi/ic_launcher_foreground.webp`
145. `app/src/main/res/mipmap-xxhdpi/ic_launcher_round.webp`
146. `app/src/main/res/mipmap-xxxhdpi/ic_launcher.webp`
147. `app/src/main/res/mipmap-xxxhdpi/ic_launcher_foreground.webp`
148. `app/src/main/res/mipmap-xxxhdpi/ic_launcher_round.webp`
149. `app/src/main/res/values/colors.xml`
150. `app/src/main/res/values/strings.xml`
151. `app/src/main/res/values/themes.xml`
152. `app/src/main/res/xml/file_paths.xml`
153. `app/src/main/res/xml/shortcuts.xml`
154. `app/src/main/res/xml/tunnel_widget_info.xml`

## Тесты исходного проекта

155. `app/src/test/java/com/wdtt/client/AccountWorkersTest.kt`
156. `app/src/test/java/com/wdtt/client/ReplaceHashListTest.kt`
157. `app/src/test/java/com/wdtt/client/TeamsWorkersTest.kt`
158. `app/src/test/java/com/wdtt/client/VkApiJoinTest.kt`
159. `go_client/account_workers_test.go`
160. `go_client/creds_cache_test.go`
161. `go_client/creds_teams_test.go`
162. `go_client/dns_chain_test.go`
163. `go_client/flow_pin_test.go`
164. `go_client/group_retry_test.go`
165. `go_client/liveness_test.go`
166. `go_client/netdiag_test.go`
167. `go_client/obfs_test.go`
168. `go_client/turn_endpoint_test.go`
169. `go_client/vk_anon_disabled_test.go`
170. `server/netdiag_test.go`
171. `server/obfs_test.go`

## Документация

172. `LICENSE`
173. `README.md`
174. `docs/vk-teams-turn/README.md`
175. `docs/vk-teams-turn/apk_dis.go.txt`
176. `docs/vk-teams-turn/teams_test.py`

## Сборка, конфигурация и скрипты

177. `.github/workflows/android-debug.yml`
178. `.github/workflows/android-release.yml`
179. `.gitignore`
180. `app/build.gradle.kts`
181. `build.gradle.kts`
182. `go.mod`
183. `go.sum`
184. `gradle.properties`
185. `gradle/gradle-daemon-jvm.properties`
186. `gradle/wrapper/gradle-wrapper.jar`
187. `gradle/wrapper/gradle-wrapper.properties`
188. `gradlew`
189. `scripts/build-go-lib.sh`
190. `scripts/build-native-libs.sh`
191. `settings.gradle.kts`

## Прочие файлы оригинала

192. `app/proguard-rules.pro`
193. `app/src/main/ic_launcher-playstore.png`
194. `go_client/go.mod`

Всего: 194 файлов.

`app/src/main/java/com/wdtt/client/update/AppUpdate.kt` включён в перечень; его перенос остаётся отложенным до отдельного указания.
