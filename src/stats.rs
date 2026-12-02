//! What the firewall did, counted by day.
//!
//! Each process writes its own file, `storage/firewall/stats/<day>.<process>.json`, so several
//! servers and workers on one machine never write over each other. A day's statistics are the
//! sum of its files.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::firewall::Refusal;
use crate::rules::Offense;

/// How many days of statistics are kept.
const KEPT_DAYS: u64 = 30;
/// How many addresses a file remembers at most: those with the most offenses.
const MOST_OFFENDERS: usize = 500;

/// What the firewall did on one day, in UTC.
///
/// In the `detect` mode, these are the requests it would have refused.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// The day, as `YYYY-MM-DD`.
    pub day: String,
    /// Requests refused because their address is on a block list.
    pub listed: u64,
    /// Requests refused because their address was banned.
    pub banned: u64,
    /// Requests for paths that only scanners ask for.
    pub traps: u64,
    /// Requests that carried an attack.
    pub attacks: u64,
    /// Requests from vulnerability scanners, by their user agent.
    pub scanners: u64,
    /// How many times an address was banned for its offenses.
    pub bans: u64,
    /// The addresses that committed offenses or were refused, with how many times.
    pub offenders: BTreeMap<String, u64>,
}

impl Stats {
    /// How many requests were refused for where they came from.
    pub fn refused(&self) -> u64 {
        self.listed + self.banned
    }

    /// How many requests were offenses themselves.
    pub fn offenses(&self) -> u64 {
        self.traps + self.attacks + self.scanners
    }

    /// Whether nothing happened.
    pub fn is_quiet(&self) -> bool {
        self.refused() + self.offenses() + self.bans == 0
    }

    /// The addresses with the most requests counted against them, the worst first.
    pub fn worst_offenders(&self, most: usize) -> Vec<(&str, u64)> {
        let mut offenders: Vec<(&str, u64)> = self
            .offenders
            .iter()
            .map(|(address, count)| (address.as_str(), *count))
            .collect();
        offenders.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
        offenders.truncate(most);
        offenders
    }

    pub(crate) fn count_refusal(&mut self, refusal: Refusal, address: &str) {
        match refusal {
            Refusal::Listed => self.listed += 1,
            Refusal::Banned => self.banned += 1,
        }
        *self.offenders.entry(address.to_owned()).or_default() += 1;
    }

    pub(crate) fn count_offense(&mut self, offense: Offense, address: &str, banned: bool) {
        match offense {
            Offense::Trap => self.traps += 1,
            Offense::Attack => self.attacks += 1,
            Offense::Scanner => self.scanners += 1,
        }
        self.bans += u64::from(banned);
        *self.offenders.entry(address.to_owned()).or_default() += 1;
    }

    fn add(&mut self, other: &Self) {
        self.listed += other.listed;
        self.banned += other.banned;
        self.traps += other.traps;
        self.attacks += other.attacks;
        self.scanners += other.scanners;
        self.bans += other.bans;
        for (address, count) in &other.offenders {
            *self.offenders.entry(address.clone()).or_default() += count;
        }
    }

    fn keep_the_worst_offenders(&mut self) {
        if self.offenders.len() > MOST_OFFENDERS {
            let kept: BTreeMap<String, u64> = self
                .worst_offenders(MOST_OFFENDERS)
                .into_iter()
                .map(|(address, count)| (address.to_owned(), count))
                .collect();
            self.offenders = kept;
        }
    }
}

/// The day that was `days_ago` days ago, as `YYYY-MM-DD` in UTC. `0` is today.
pub(crate) fn day(days_ago: u64) -> String {
    let today = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs() / 86_400);

    date_of(today.saturating_sub(days_ago))
}

/// The date of a day counted from 1970-01-01, by Howard Hinnant's algorithm.
fn date_of(days: u64) -> String {
    let shifted = days as i64 + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_shifted + 2) / 5 + 1;
    let month = if month_shifted < 10 {
        month_shifted + 3
    } else {
        month_shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);

    format!("{year:04}-{month:02}-{day:02}")
}

fn directory_of(firewall: &Path) -> PathBuf {
    firewall.join("stats")
}

/// A day's statistics: the sum of what every process wrote.
pub(crate) fn read(firewall: &Path, day: &str) -> Stats {
    let mut stats = Stats {
        day: day.to_owned(),
        ..Stats::default()
    };
    let prefix = format!("{day}.");

    for entry in std::fs::read_dir(directory_of(firewall))
        .into_iter()
        .flatten()
        .flatten()
    {
        if entry.file_name().to_string_lossy().starts_with(&prefix)
            && let Some(written) = read_file(&entry.path())
        {
            stats.add(&written);
        }
    }

    stats
}

fn read_file(path: &Path) -> Option<Stats> {
    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// Adds what this process counted since the last time to its file of today, and removes the
/// files of days long gone.
pub(crate) fn write(firewall: &Path, counted: &Stats) -> std::io::Result<()> {
    let directory = directory_of(firewall);
    let today = day(0);
    let path = directory.join(format!("{today}.{}.json", std::process::id()));

    let mut stats = read_file(&path).unwrap_or_default();
    stats.day = today;
    stats.add(counted);
    stats.keep_the_worst_offenders();

    std::fs::create_dir_all(&directory)?;
    // Written beside and moved into place, so a reader never sees half a file.
    let beside = path.with_extension("tmp");
    std::fs::write(&beside, serde_json::to_vec(&stats).unwrap_or_default())?;
    std::fs::rename(&beside, &path)?;

    let oldest = day(KEPT_DAYS);
    for entry in std::fs::read_dir(&directory)?.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".json") && name.as_str() < oldest.as_str() {
            let _ = std::fs::remove_file(entry.path());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Stats, date_of};
    use crate::firewall::Refusal;
    use crate::rules::Offense;

    #[test]
    fn days_become_dates() {
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(19_782), "2024-02-29");
        assert_eq!(date_of(20_789), "2026-12-02");
    }

    #[test]
    fn requests_are_counted_by_what_they_were() {
        let mut stats = Stats::default();
        stats.count_refusal(Refusal::Listed, "203.0.113.7");
        stats.count_refusal(Refusal::Banned, "203.0.113.8");
        stats.count_offense(Offense::Trap, "203.0.113.8", false);
        stats.count_offense(Offense::Attack, "203.0.113.8", true);

        assert_eq!((stats.refused(), stats.offenses(), stats.bans), (2, 2, 1));
        assert_eq!(stats.worst_offenders(1), [("203.0.113.8", 3)]);
        assert!(!stats.is_quiet());
        assert!(Stats::default().is_quiet());
    }
}
