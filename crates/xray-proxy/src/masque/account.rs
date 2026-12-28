#![allow(non_snake_case, non_camel_case_types, non_upper_case_globals)]
//! MASQUE user validation. Ported from `proxy/masque/account.go`.

use std::collections::HashMap;
use std::sync::RwLock;
use subtle::ConstantTimeEq;
use xray_common::{MemoryUser, Result, UserAccount, XrayError};
use xray_config::PasswordAccount;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatorUser {
    pub email: String,
    pub level: u32,
    pub password: String,
}

impl ValidatorUser {
    pub fn from_config(account: &PasswordAccount) -> Self {
        Self {
            email: account.Email.clone(),
            level: account.Level,
            password: account.Password.clone(),
        }
    }

    pub fn to_memory_user(&self) -> MemoryUser {
        MemoryUser {
            Email: self.email.clone(),
            Level: self.level,
            Account: UserAccount::Trojan {
                password: self.password.clone(),
            },
        }
    }
}

pub fn password_from_user(user: &MemoryUser) -> Option<String> {
    match &user.Account {
        UserAccount::Trojan { password } => Some(password.clone()),
        UserAccount::Shadowsocks { password, .. } => Some(password.clone()),
        _ => None,
    }
}

#[derive(Default)]
pub struct Validator {
    users: RwLock<HashMap<String, ValidatorUser>>,
}

impl Validator {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, user: ValidatorUser) -> Result<()> {
        if user.email.is_empty() || user.email.contains(':') {
            return Err(XrayError::Config(format!("invalid email {}", user.email)));
        }
        if user.password.is_empty() {
            return Err(XrayError::Config(format!(
                "empty password for {}",
                user.email
            )));
        }
        let key = user.email.to_ascii_lowercase();
        let mut users = self.users.write().expect("masque users");
        if users.contains_key(&key) {
            return Err(XrayError::Config(format!(
                "user {} already exists",
                user.email
            )));
        }
        users.insert(key, user);
        Ok(())
    }

    pub fn del_by_email(&self, email: &str) -> Result<ValidatorUser> {
        let key = email.to_ascii_lowercase();
        let mut users = self.users.write().expect("masque users");
        users
            .remove(&key)
            .ok_or_else(|| XrayError::Config(format!("user {email} not found")))
    }

    pub fn contains(&self, user: &ValidatorUser) -> bool {
        let key = user.email.to_ascii_lowercase();
        self.users
            .read()
            .expect("masque users")
            .get(&key)
            .is_some_and(|current| current == user)
    }

    pub fn get(&self, email: &str, password: &str) -> Option<ValidatorUser> {
        let key = email.to_ascii_lowercase();
        let user = self
            .users
            .read()
            .expect("masque users")
            .get(&key)
            .cloned()?;
        let expected = user.password.as_bytes();
        let provided = password.as_bytes();
        if expected.len() != provided.len() || !bool::from(expected.ct_eq(provided)) {
            return None;
        }
        Some(user)
    }

    pub fn get_all(&self) -> Vec<ValidatorUser> {
        self.users
            .read()
            .expect("masque users")
            .values()
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_lifecycle_and_case_insensitive_auth() {
        let validator = Validator::new();
        let user = ValidatorUser {
            email: "Alice@Example.com".into(),
            level: 1,
            password: "secret".into(),
        };
        validator.add(user.clone()).unwrap();
        assert!(validator.add(user.clone()).is_err());
        assert!(validator.get("alice@example.com", "wrong").is_none());
        let got = validator.get("ALICE@example.com", "secret").unwrap();
        assert_eq!(got, user);
        assert!(validator.contains(&got));
        let removed = validator.del_by_email("alice@example.com").unwrap();
        assert_eq!(removed, user);
        assert!(validator.get("alice@example.com", "secret").is_none());
        assert!(validator.del_by_email("alice@example.com").is_err());
    }

    #[test]
    fn invalid_users_are_rejected() {
        let validator = Validator::new();
        assert!(
            validator
                .add(ValidatorUser {
                    email: "a:b".into(),
                    level: 0,
                    password: "p".into(),
                })
                .is_err()
        );
        assert!(
            validator
                .add(ValidatorUser {
                    email: "a".into(),
                    level: 0,
                    password: String::new(),
                })
                .is_err()
        );
    }
}
