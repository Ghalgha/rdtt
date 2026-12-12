#[tokio::main]
async fn main() {
    if let Err(error) = rdtt::server_main::run().await {
        rdtt::server_log!("{error}");
        std::process::exit(1);
    }
}
