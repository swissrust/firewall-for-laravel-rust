use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::config::FirewallConfig;
use crate::lists::Lists;
use crate::network::Networks;
use crate::rules::Offense;
use crate::stats::{self, Stats};

/// How many addresses the firewall remembers offenses of. Past it, expired records are dropped,
/// and new addresses wait until there is room, so a flood can't use up the process's memory.
const MOST_RECORDS: usize = 100_000;

/// How many times as many offenses it takes to get banned when a browser marked them as sent by
/// another site.
const LENIENCY: u32 = 10;

/// What the firewall does with a request it objects to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Log the request and let it through. The mode to start with.
    Detect,
    /// Answer the request with `403 Forbidden`.
    Block,
}

impl Mode {
    /// The mode's name, such as `detect`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detect => "detect",
            Self::Block => "block",
        }
    }
}

/// Why the firewall refuses an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The address is on a block list.
    Listed,
    /// The address is banned for a while, for its offenses or by the application.
    Banned,
}

impl Refusal {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Listed => "listed",
            Self::Banned => "banned",
        }
    }
}

#[derive(Default)]
struct Record {
    strikes: u32,
    /// Offenses a browser marked as sent by another site. They are counted apart, against a
    /// limit `LENIENCY` times as high.
    foreign_strikes: u32,
    first_strike: Option<Instant>,
    banned_until: Option<Instant>,
}

impl Record {
    fn is_banned(&self, now: Instant) -> bool {
        self.banned_until.is_some_and(|until| until > now)
    }
}

/// The firewall's state in this process: its lists, and the offenses it remembers.
#[derive(Clone)]
pub(crate) struct Firewall(Arc<Inner>);

struct Inner {
    mode: Mode,
    strikes: u32,
    window: Duration,
    ban_for: Duration,
    allow: Networks,
    block: Networks,
    traps: Vec<String>,
    directory: PathBuf,
    lists: RwLock<Lists>,
    records: Mutex<HashMap<IpAddr, Record>>,
    /// What was counted since it was last written down.
    counted: Mutex<Stats>,
}

impl Firewall {
    pub(crate) fn new(config: &FirewallConfig, directory: PathBuf) -> Self {
        let mode = match config.mode.trim().to_ascii_lowercase().as_str() {
            "block" => Mode::Block,
            "detect" => Mode::Detect,
            other => {
                tracing::warn!(target: "firewall", "FIREWALL_MODE is `{other}`, which isn't `detect` or `block`. The firewall only detects.");
                Mode::Detect
            }
        };

        Self(Arc::new(Inner {
            mode,
            strikes: config.strikes.max(1),
            window: Duration::from_secs(config.window_minutes.max(1) * 60),
            ban_for: Duration::from_secs(config.ban_minutes.max(1) * 60),
            allow: networks_of(config.allow.as_deref(), "FIREWALL_ALLOW"),
            block: networks_of(config.block.as_deref(), "FIREWALL_BLOCK"),
            traps: config
                .traps
                .as_deref()
                .unwrap_or_default()
                .split(',')
                .map(|trap| trap.trim().to_lowercase())
                .filter(|trap| !trap.is_empty())
                .collect(),
            lists: RwLock::new(Lists::load(&directory)),
            directory,
            records: Mutex::default(),
            counted: Mutex::default(),
        }))
    }

    pub(crate) fn mode(&self) -> Mode {
        self.0.mode
    }

    pub(crate) fn traps(&self) -> &[String] {
        &self.0.traps
    }

    pub(crate) fn allows(&self, ip: IpAddr) -> bool {
        self.0.allow.contains(ip)
    }

    /// Why the address is refused right now, or `None` when it isn't.
    pub(crate) fn reason_to_refuse(&self, ip: IpAddr) -> Option<Refusal> {
        if self.allows(ip) {
            return None;
        }
        if self.0.block.contains(ip) || self.0.lists.read().expect("the lists").contains(ip) {
            return Some(Refusal::Listed);
        }

        let records = self.0.records.lock().expect("the records");

        records
            .get(&counted(ip))
            .is_some_and(|record| record.is_banned(Instant::now()))
            .then_some(Refusal::Banned)
    }

    /// Counts an offense against the address, and bans it when it has committed too many within
    /// the window. Returns whether this offense got it banned.
    ///
    /// An offense sent by another site, as the browser marks it, may be a page elsewhere abusing
    /// its visitor, so it takes `LENIENCY` times as many of them to get banned. It can't take
    /// forever, because whoever sends the request writes the mark.
    pub(crate) fn strike(&self, ip: IpAddr, sent_by_another_site: bool) -> bool {
        let ip = counted(ip);
        let now = Instant::now();
        let mut records = self.0.records.lock().expect("the records");

        if !records.contains_key(&ip) && !make_room(&mut records, now) {
            return false;
        }

        let record = records.entry(ip).or_default();
        if record
            .first_strike
            .is_none_or(|first| now.duration_since(first) > self.0.window)
        {
            record.first_strike = Some(now);
            record.strikes = 0;
            record.foreign_strikes = 0;
        }
        if sent_by_another_site {
            record.foreign_strikes += 1;
        } else {
            record.strikes += 1;
        }

        let too_many = record.strikes >= self.0.strikes
            || record.foreign_strikes >= self.0.strikes.saturating_mul(LENIENCY);
        let banned = too_many && !record.is_banned(now);
        if banned {
            record.banned_until = Some(now + self.0.ban_for);
        }

        banned
    }

    pub(crate) fn ban(&self, ip: IpAddr, duration: Duration) {
        if self.allows(ip) {
            return;
        }

        let ip = counted(ip);
        let now = Instant::now();
        let mut records = self.0.records.lock().expect("the records");

        if records.contains_key(&ip) || make_room(&mut records, now) {
            records.entry(ip).or_default().banned_until = Some(now + duration);
        }
    }

    pub(crate) fn count_refusal(&self, refusal: Refusal, ip: IpAddr) {
        self.0
            .counted
            .lock()
            .expect("the counts")
            .count_refusal(refusal, &ip.to_string());
    }

    pub(crate) fn count_offense(&self, offense: Offense, ip: IpAddr, banned: bool) {
        self.0
            .counted
            .lock()
            .expect("the counts")
            .count_offense(offense, &ip.to_string(), banned);
    }

    /// The statistics of a day, with what this process hasn't written down yet.
    pub(crate) fn stats(&self, days_ago: u64) -> Stats {
        self.write_down_the_counts();

        stats::read(&self.0.directory, &stats::day(days_ago))
    }

    fn write_down_the_counts(&self) {
        let counted = std::mem::take(&mut *self.0.counted.lock().expect("the counts"));
        if counted.is_quiet() {
            return;
        }
        if let Err(error) = stats::write(&self.0.directory, &counted) {
            tracing::warn!(target: "firewall", "The statistics couldn't be written: {error}");
        }
    }

    /// Reads the block lists again when a file changed, forgets what has expired, and writes
    /// down what was counted.
    pub(crate) fn refresh(&self) {
        self.write_down_the_counts();

        let current = self
            .0
            .lists
            .read()
            .expect("the lists")
            .fingerprint()
            .to_owned();

        if Lists::fingerprint_of(&self.0.directory) != current {
            *self.0.lists.write().expect("the lists") = Lists::load(&self.0.directory);
        }

        let now = Instant::now();
        let window = self.0.window;
        self.0
            .records
            .lock()
            .expect("the records")
            .retain(|_, record| is_current(record, now, window));
    }

    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.0.records.lock().expect("the records").len()
    }
}

fn is_current(record: &Record, now: Instant, window: Duration) -> bool {
    record.is_banned(now)
        || record
            .first_strike
            .is_some_and(|first| now.duration_since(first) <= window)
}

/// The address offenses are counted against. An IPv6 customer is handed a whole `/64` and can
/// send every request from another address in it, so the network is counted, not the address.
fn counted(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => {
            let [a, b, c, d, ..] = ip.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
        }
        ip => ip,
    }
}

/// Makes room for one more address: drops what has run out, and when every record is a
/// running ban, the one that ends first. Counting never stops because the memory is full.
fn make_room(records: &mut HashMap<IpAddr, Record>, now: Instant) -> bool {
    if records.len() >= MOST_RECORDS {
        records.retain(|_, record| record.is_banned(now));
    }
    if records.len() >= MOST_RECORDS
        && let Some(soonest) = records
            .iter()
            .min_by_key(|(_, record)| record.banned_until)
            .map(|(ip, _)| *ip)
    {
        records.remove(&soonest);
    }

    records.len() < MOST_RECORDS
}

fn networks_of(list: Option<&str>, variable: &str) -> Networks {
    let (networks, ignored) = Networks::from_list(list.unwrap_or_default());

    for entry in ignored {
        tracing::warn!(target: "firewall", "{variable} holds `{entry}`, which isn't an address or a network. It is ignored.");
    }

    networks
}

#[cfg(test)]
mod tests {
    use super::*;

    fn firewall(allow: Option<&str>) -> Firewall {
        let config = FirewallConfig {
            enabled: true,
            mode: "block".to_owned(),
            strikes: 2,
            window_minutes: 10,
            ban_minutes: 60,
            allow: allow.map(ToOwned::to_owned),
            block: Some("198.51.100.0/24".to_owned()),
            traps: None,
            lists: None,
            storage: "firewall".to_owned(),
            mail_to: None,
        };

        Firewall::new(&config, PathBuf::from("/nonexistent"))
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn an_address_is_banned_at_the_last_strike() {
        let firewall = firewall(None);

        assert!(!firewall.strike(ip("203.0.113.7"), false));
        assert_eq!(firewall.reason_to_refuse(ip("203.0.113.7")), None);
        assert!(firewall.strike(ip("203.0.113.7"), false));
        assert_eq!(
            firewall.reason_to_refuse(ip("203.0.113.7")),
            Some(Refusal::Banned)
        );
        assert_eq!(firewall.reason_to_refuse(ip("203.0.113.8")), None);
    }

    #[test]
    fn an_ipv6_network_is_counted_as_one() {
        let firewall = firewall(None);

        assert!(!firewall.strike(ip("2001:db8:1:2::1"), false));
        assert!(firewall.strike(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd"), false));

        assert_eq!(
            firewall.reason_to_refuse(ip("2001:db8:1:2::99")),
            Some(Refusal::Banned)
        );
        assert_eq!(firewall.reason_to_refuse(ip("2001:db8:1:3::1")), None);
        assert_eq!(firewall.remembered(), 1);
    }

    #[test]
    fn the_allow_list_wins_over_every_block() {
        let firewall = firewall(Some("198.51.100.7, 203.0.113.7"));

        firewall.ban(ip("203.0.113.7"), Duration::from_secs(60));

        assert_eq!(firewall.reason_to_refuse(ip("203.0.113.7")), None);
        assert_eq!(firewall.reason_to_refuse(ip("198.51.100.7")), None);
        assert_eq!(
            firewall.reason_to_refuse(ip("198.51.100.8")),
            Some(Refusal::Listed)
        );
    }

    #[test]
    fn a_ban_that_ran_out_is_forgotten() {
        let firewall = firewall(None);

        firewall.ban(ip("203.0.113.7"), Duration::ZERO);
        assert_eq!(firewall.reason_to_refuse(ip("203.0.113.7")), None);
        assert_eq!(firewall.remembered(), 1);

        firewall.refresh();
        assert_eq!(firewall.remembered(), 0);
    }
}
