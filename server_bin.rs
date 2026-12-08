#[tokio::main]
async fn main() {
    if let Err(error) = rdtt::server_main::run().await {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
