use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionStep {
    Dns,
    Vk,
    Captcha,
    Wrap,
    Turn,
    Dtls,
    Workers,
    Vpn,
    Raw,
    Socks,
    Done,
}

impl ConnectionStep {
    pub fn order(self) -> u8 {
        match self {
            Self::Dns => 0,
            Self::Vk => 1,
            Self::Captcha => 2,
            Self::Wrap => 3,
            Self::Turn => 4,
            Self::Dtls => 5,
            Self::Workers => 6,
            Self::Vpn | Self::Raw | Self::Socks => 7,
            Self::Done => 8,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Dns => "DNS",
            Self::Vk => "VK",
            Self::Captcha => "Капча",
            Self::Wrap => "WRAP",
            Self::Turn => "TURN",
            Self::Dtls => "DTLS",
            Self::Workers => "Потоки",
            Self::Vpn => "VPN",
            Self::Raw => "Raw",
            Self::Socks => "SOCKS",
            Self::Done => "OK",
        }
    }

    pub fn detail(self) -> &'static str {
        match self {
            Self::Dns => "Проверка DNS до VK",
            Self::Vk => "Получение TURN-кредов",
            Self::Captcha => "Решение Smart Captcha",
            Self::Wrap => "RTP-маскировка трафика",
            Self::Turn => "Relay через VK",
            Self::Dtls => "Handshake с сервером",
            Self::Workers => "Активация воркеров",
            Self::Vpn => "Запуск WireGuard",
            Self::Raw => "Настройка raw-IP туннеля",
            Self::Socks => "Локальный SOCKS5",
            Self::Done => "Туннель работает",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ConnectionTransportKind {
    #[default]
    Vpn,
    Raw,
    Socks,
}

#[derive(Clone, Debug)]
pub struct ConnectionPipelineState {
    pub current: Option<ConnectionStep>,
    pub completed: HashSet<ConnectionStep>,
    pub failed: Option<ConnectionStep>,
    pub visible: bool,
    pub captcha_required: bool,
    pub timed_out: bool,
    pub timeout_sec: i32,
    pub transport_kind: ConnectionTransportKind,
    pub dtls_used: bool,
}

impl Default for ConnectionPipelineState {
    fn default() -> Self {
        Self {
            current: None,
            completed: HashSet::new(),
            failed: None,
            visible: false,
            captcha_required: false,
            timed_out: false,
            timeout_sec: 10,
            transport_kind: ConnectionTransportKind::Vpn,
            dtls_used: true,
        }
    }
}

impl ConnectionPipelineState {
    pub fn final_transport_step(&self) -> ConnectionStep {
        match self.transport_kind {
            ConnectionTransportKind::Vpn => ConnectionStep::Vpn,
            ConnectionTransportKind::Raw => ConnectionStep::Raw,
            ConnectionTransportKind::Socks => ConnectionStep::Socks,
        }
    }

    pub fn steps_to_show(&self) -> Vec<ConnectionStep> {
        let mut steps = vec![ConnectionStep::Dns, ConnectionStep::Vk];
        if self.captcha_required {
            steps.push(ConnectionStep::Captcha);
        }
        steps.push(ConnectionStep::Wrap);
        steps.push(ConnectionStep::Turn);
        if self.dtls_used {
            steps.push(ConnectionStep::Dtls);
        }
        steps.push(ConnectionStep::Workers);
        steps.push(self.final_transport_step());
        steps
    }
}
