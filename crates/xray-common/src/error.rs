#[derive(Debug, thiserror::Error)]
pub enum XrayError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("config error: {0}")]
    Config(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("auth error: {0}")]
    Auth(String),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("routing error: {0}")]
    Routing(String),
    #[error("dns error: {0}")]
    Dns(String),
    #[error("timeout")]
    Timeout,
    #[error("closed")]
    Closed,
    #[error("unsupported: {0}")]
    Unsupported(String),
}
pub type Result<T> = std::result::Result<T, XrayError>;
