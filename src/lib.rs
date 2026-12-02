//! A firewall inside your [Laravel for Rust](https://github.com/laravel/rust-framework)
//! application.
//!
//! Minutes after a site goes online, scanners ask it for `/.env`, `/wp-login.php`, and
//! `/.git/config`. The firewall recognizes them by what they ask for, bans the addresses they
//! come from, and enforces block lists, yours and public ones.
//!
//! # Getting started
//!
//! Register [`FirewallServiceProvider`] in `src/app.rs`:
//!
//! ```no_run
//! use laravel::Application;
//!
//! Application::configure().with_providers(|providers| {
//!     providers.add(firewall::FirewallServiceProvider);
//! });
//! ```
//!
//! The firewall starts in the `detect` mode: it logs what it would block, and blocks nothing.
//! Read the log for a few days, and when it names no visitor of yours, set
//! `FIREWALL_MODE=block`.
//!
//! # Banning from your code
//!
//! Your application knows things the firewall can't, such as a tenth wrong password:
//!
//! ```no_run
//! # async fn example(request: laravel::http::Request) -> laravel::Result<()> {
//! use std::time::Duration;
//!
//! firewall::ban(request.ip(), Duration::from_secs(3600)).await?;
//! # Ok(())
//! # }
//! ```

#![warn(missing_docs)]

mod commands;
mod config;
mod firewall;
mod lists;
mod middleware;
mod network;
mod notification;
mod provider;
mod rules;
mod stats;
mod tools;

use std::net::IpAddr;
use std::time::Duration;

pub use config::FirewallConfig;
pub use firewall::Mode;
pub use notification::{Recipient, SummaryNotification};
pub use provider::FirewallServiceProvider;
pub use rules::Offense;
pub use stats::Stats;

use crate::firewall::Firewall;

/// Bans an address from this process for a while, whatever the mode's log would say.
///
/// The ban is enforced in the `block` mode and logged in the `detect` mode. An address on the
/// allow list is never banned.
///
/// # Errors
///
/// Fails when [`FirewallServiceProvider`] isn't registered, or the firewall is turned off.
pub async fn ban(ip: IpAddr, duration: Duration) -> laravel::Result<()> {
    laravel::container::resolve::<Firewall>()
        .await?
        .ban(ip, duration);

    Ok(())
}

/// Whether the firewall refuses an address right now: it is banned or on a block list, and not
/// on the allow list.
///
/// # Errors
///
/// Fails when [`FirewallServiceProvider`] isn't registered, or the firewall is turned off.
pub async fn is_blocked(ip: IpAddr) -> laravel::Result<bool> {
    Ok(laravel::container::resolve::<Firewall>()
        .await?
        .reason_to_refuse(ip)
        .is_some())
}

/// What the firewall did on a day: `0` is today, `1` yesterday, up to 30 days back. Days are
/// counted in UTC.
///
/// # Errors
///
/// Fails when [`FirewallServiceProvider`] isn't registered, or the firewall is turned off.
pub async fn stats(days_ago: u64) -> laravel::Result<Stats> {
    Ok(laravel::container::resolve::<Firewall>()
        .await?
        .stats(days_ago))
}
