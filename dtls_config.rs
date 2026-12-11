use std::sync::Arc;
use std::time::Duration;

use rtci_crypto::{RTCCryptoProvider, default_provider};
use rtci_dtls::{
    cipher_suite::CipherSuiteId,
    config::{ConfigBuilder, DtlsVersion, ExtendedMasterSecretType, HandshakeConfig},
    crypto::Certificate,
};

pub fn new_session_dtls_config() -> Result<HandshakeConfig, String> {
    new_session_dtls_config_with_timeout(Duration::from_secs(20))
}

pub fn new_session_dtls_config_with_timeout(timeout: Duration) -> Result<HandshakeConfig, String> {
    let provider: Arc<dyn RTCCryptoProvider> =
        default_provider().map_err(|error| error.to_string())?;
    let certificate = Certificate::generate_self_signed(
        Vec::<String>::new(),
        provider.crypto(),
    )
    .map_err(|error| error.to_string())?;

    ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![certificate])
        .with_cipher_suites(vec![
            CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        ])
        .with_extended_master_secret(ExtendedMasterSecretType::Require)
        .with_flight_interval(Duration::from_millis(500))
        .with_handshake_timeout(Some(timeout))
        .with_mtu(1100)
        .with_connection_id(Some(0))
        .with_insecure_skip_verify(true)
        .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
        .build(true, None)
        .map_err(|error| error.to_string())
}

pub fn new_server_dtls_config() -> Result<HandshakeConfig, String> {
    let provider: Arc<dyn RTCCryptoProvider> =
        default_provider().map_err(|error| error.to_string())?;
    let certificate = Certificate::generate_self_signed(
        Vec::<String>::new(),
        provider.crypto(),
    )
    .map_err(|error| error.to_string())?;

    ConfigBuilder::default()
        .with_crypto_provider(provider)
        .with_certificates(vec![certificate])
        .with_cipher_suites(vec![
            CipherSuiteId::Tls_Ecdhe_Ecdsa_With_Aes_128_Gcm_Sha256,
        ])
        .with_extended_master_secret(ExtendedMasterSecretType::Require)
        .with_flight_interval(Duration::from_millis(500))
        .with_handshake_timeout(Some(Duration::from_secs(60)))
        .with_mtu(1100)
        .with_connection_id(Some(8))
        .with_protocol_versions(DtlsVersion::Dtls1_2, DtlsVersion::Dtls1_2)
        .build(false, None)
        .map_err(|error| error.to_string())
}
