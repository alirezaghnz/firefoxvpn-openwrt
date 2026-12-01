pub mod socks5;
pub fn start() -> std::io::Result<()> {
    socks5::start_listener("127.0.0.1:1080")
}
