//! VMess AEAD v1 with native multiplex and opt-in legacy body security.
mod aead;
mod body;
mod encoding;
pub mod inbound;
pub mod outbound;
mod validator;
