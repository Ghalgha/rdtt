pub fn worker_error_hint(error: Option<&str>) -> &'static str {
    let Some(error) = error else { return ""; };
    let text = error.to_lowercase();
    if text.contains("wrap_auth_timeout") {
        "сервер не ответил на WRAP/DTLS — проверьте пароль, IP/порт и что wdtt-server запущен"
    } else if text.contains("context canceled") {
        "соединение прервано до handshake — часто сервер недоступен, UDP режет оператор или сменилась сеть"
    } else if text.contains("context deadline exceeded") {
        "таймаут handshake — сервер не отвечает, проверьте VPS, файрвол и пароль WRAP"
    } else if text.contains("deadline exceeded") || text.contains("timeout") || text.contains("i/o timeout") {
        "таймаут — сервер не отвечает, проверьте доступность VPS и пароль"
    } else if text.contains("connection refused") {
        "сервер отклонил подключение — проверьте IP, порт DTLS и что wdtt-server запущен"
    } else if text.contains("connection reset") {
        "сервер сбросил соединение — возможен неверный пароль WRAP или перезапуск сервера"
    } else if text.contains("no route") || text.contains("network is unreachable") {
        "нет маршрута до сервера — проверьте интернет; отключите другие VPN/прокси"
    } else if text.contains("lookup") || text.contains("no such host") {
        "DNS не резолвит адрес — смените DNS в ⚙️ → Сеть"
    } else if text.contains("turn квота") || text.contains("quota") || text.contains("486") {
        "VK исчерпал TURN-слоты — уменьшите потоки или смените VK-хеш/аккаунт"
    } else if text.contains("turn allocate") {
        "ошибка TURN relay — VK может резать UDP; попробуйте другой хеш или режим капчи"
    } else if text.contains("rate limit") || text.contains("flood") || text.contains("error 29") {
        "VK временно ограничил запросы — подождите или смените IP/хеш"
    } else if text.contains("rtp aead") || text.contains("auth failed") || text.contains("tag mismatch") {
        "ошибка WRAP/RTP — неверный пароль или несовместимая версия сервера"
    } else if text.contains("fatal_auth") || text.contains("неверный пароль") {
        "неверный пароль подключения или истёк срок действия"
    } else if text.contains("cannot create socket") {
        "не удалось открыть UDP-сокет — ограничение прошивки или нет сети"
    } else {
        ""
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn known_error_categories_match_source_hints() {
        assert!(worker_error_hint(Some("connection refused")).contains("сервер отклонил"));
        assert!(worker_error_hint(Some("fatal_auth")).contains("неверный пароль"));
        assert_eq!(worker_error_hint(None), "");
    }
}
