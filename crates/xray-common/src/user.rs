#[derive(Debug, Clone)]
pub struct MemoryUser {
    pub Email: String,
    pub Level: u32,
    pub Account: UserAccount,
}
#[derive(Debug, Clone)]
pub enum UserAccount {
    Vless {
        id: uuid::Uuid,
        flow: String,
        encryption: String,
        reverse_tag: Option<String>,
    },
    Vmess {
        id: uuid::Uuid,
        alter_id: u16,
        security: String,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
}
