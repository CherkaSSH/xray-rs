use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio_util::sync::CancellationToken;
use xray_common::{
    MemoryUser, Result, UserAccount, XrayError, antireplay::ReplayFilter, crypto::vmess_cmd_key,
};

use super::aead::{AuthIdCipher, Key};

pub(super) struct Account {
    pub user: MemoryUser,
    pub key: Key,
    pub revoked: CancellationToken,
    cipher: AuthIdCipher,
}

#[derive(Default)]
struct Accounts {
    by_key: HashMap<Key, Arc<Account>>,
    emails: HashMap<String, Key>,
}

pub(super) struct Validator {
    accounts: RwLock<Accounts>,
    auth_ids: ReplayFilter,
    sessions: ReplayFilter,
}

impl Validator {
    pub fn new() -> Self {
        Self {
            accounts: RwLock::default(),
            auth_ids: ReplayFilter::NewMapFilter(Duration::from_secs(120)),
            sessions: ReplayFilter::NewMapFilter(Duration::from_secs(180)),
        }
    }

    pub fn add(&self, user: MemoryUser) -> Result<()> {
        let UserAccount::Vmess { id, .. } = &user.Account else {
            return Err(XrayError::Config("expected a VMess account".into()));
        };
        let key = vmess_cmd_key(id);
        let cipher = AuthIdCipher::new(&key);
        let mut accounts = self.accounts.write().unwrap_or_else(|e| e.into_inner());
        let email = user.Email.to_lowercase();
        if accounts.by_key.contains_key(&key) || accounts.emails.contains_key(&email) {
            return Err(XrayError::Config("duplicate VMess ID or email".into()));
        }
        if !email.is_empty() {
            accounts.emails.insert(email, key);
        }
        accounts.by_key.insert(
            key,
            Arc::new(Account {
                user,
                key,
                cipher,
                revoked: CancellationToken::new(),
            }),
        );
        Ok(())
    }

    pub fn remove(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            return Err(XrayError::Config("missing VMess email".into()));
        }
        let mut accounts = self.accounts.write().unwrap_or_else(|e| e.into_inner());
        let key = accounts
            .emails
            .remove(&email.to_lowercase())
            .ok_or_else(|| XrayError::Config("VMess user not found".into()))?;
        let account = accounts
            .by_key
            .remove(&key)
            .expect("email references an active account");
        drop(accounts);
        account.revoked.cancel();
        Ok(())
    }

    pub fn users(&self) -> Vec<MemoryUser> {
        self.accounts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .by_key
            .values()
            .map(|a| a.user.clone())
            .collect()
    }

    pub fn authenticate(&self, id: Key, now: u64) -> Result<Arc<Account>> {
        let account = self
            .accounts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .by_key
            .values()
            .find(|a| a.cipher.matches(id, now))
            .cloned()
            .ok_or_else(|| XrayError::Auth("unknown or expired VMess AuthID".into()))?;
        if !self.auth_ids.Check(&id) {
            return Err(XrayError::Auth("replayed VMess AuthID".into()));
        }
        Ok(account)
    }

    pub fn check_session(&self, account: &Account, body: &[u8]) -> Result<()> {
        // A new AuthID must not allow the same user to reuse a body key and IV.
        let mut id = [0; 48];
        id[..16].copy_from_slice(&account.key);
        id[16..].copy_from_slice(body);
        if !self.sessions.Check(&id) {
            return Err(XrayError::Auth("replayed VMess session".into()));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn auth_id_among_many_users_and_revocation() -> Result<()> {
        let users = Validator::new();
        let now = 1_700_000_000;
        let key = vmess_cmd_key(&Uuid::from_u128(10_001));
        let cipher = AuthIdCipher::new(&key);
        let id = cipher.create(now);
        assert!(users.authenticate(id, now).is_err());
        for i in 0..=10_001 {
            users.add(MemoryUser {
                Email: format!("Demo{i}"),
                Level: 2,
                Account: UserAccount::Vmess {
                    id: Uuid::from_u128(i),
                    alter_id: 0,
                    security: "auto".into(),
                },
            })?;
        }
        let account = users.authenticate(id, now)?;
        assert_eq!(account.user.Email, "Demo10001");
        assert!(users.authenticate(id, now).is_err());
        assert!(users.add(account.user.clone()).is_err());
        users.remove("demo10001")?;
        assert!(account.revoked.is_cancelled());
        assert!(users.authenticate(cipher.create(now), now).is_err());
        assert!(users.remove("Demo10001").is_err());
        assert_eq!(users.users().len(), 10_001);
        Ok(())
    }
}
