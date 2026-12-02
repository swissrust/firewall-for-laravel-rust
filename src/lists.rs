//! Block lists as text files in the storage directory, one address or network on each line.
//!
//! Files are what the server's processes and the console share: `firewall:block` writes one, and
//! every process reads it again within seconds.

use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::network::{Network, Networks};

/// The file `firewall:block` and `firewall:unblock` keep.
pub(crate) const BLOCKED: &str = "blocked.txt";

/// The block lists of a directory, with what its files looked like when they were read.
#[derive(Default)]
pub(crate) struct Lists {
    networks: Networks,
    fingerprint: String,
}

impl Lists {
    pub(crate) fn load(directory: &Path) -> Self {
        let mut networks = Networks::default();

        for file in files_in(directory) {
            for network in fs::read_to_string(&file)
                .as_deref()
                .map(networks_in)
                .unwrap_or_default()
            {
                networks.insert(network);
            }
        }

        Self {
            networks,
            fingerprint: Self::fingerprint_of(directory),
        }
    }

    /// The names, sizes, and modification times of the directory's lists, to tell cheaply whether
    /// one changed.
    pub(crate) fn fingerprint_of(directory: &Path) -> String {
        files_in(directory)
            .iter()
            .filter_map(|file| {
                let metadata = fs::metadata(file).ok()?;
                let modified = metadata.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;

                Some(format!(
                    "{}:{}:{};",
                    file.display(),
                    metadata.len(),
                    modified.as_nanos()
                ))
            })
            .collect()
    }

    pub(crate) fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    pub(crate) fn contains(&self, ip: IpAddr) -> bool {
        self.networks.contains(ip)
    }
}

/// The directory's `.txt` files, in a stable order.
pub(crate) fn files_in(directory: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "txt"))
        .collect();
    files.sort();

    files
}

/// The networks in a list's text. A line holds one address or network, and may go on with a
/// comment after `#` or `;`, which is how the lists of Spamhaus and FireHOL are written.
pub(crate) fn networks_in(text: &str) -> Vec<Network> {
    text.lines()
        .filter_map(|line| Network::parse(entry_of(line)?))
        .collect()
}

/// A public list's text without the networks that aren't routed on the internet or are wider
/// than any real network, and how many of them were left out. Comments are kept, because they say whose list it is.
pub(crate) fn without_private_networks(text: &str) -> (String, usize) {
    let mut left_out = 0;
    let kept = text
        .lines()
        .filter(|line| {
            let private = entry_of(line)
                .and_then(Network::parse)
                .is_some_and(|network| network.is_private() || network.is_too_wide());
            left_out += usize::from(private);

            !private
        })
        .map(|line| format!("{line}\n"))
        .collect();

    (kept, left_out)
}

fn entry_of(line: &str) -> Option<&str> {
    line.split(['#', ';']).next()?.split_whitespace().next()
}

/// Adds an entry to the directory's own block list, unless it is there already.
pub(crate) fn block(directory: &Path, entry: &str, note: Option<&str>) -> std::io::Result<bool> {
    let file = directory.join(BLOCKED);
    let text = fs::read_to_string(&file).unwrap_or_default();

    if text.lines().any(|line| entry_of(line) == Some(entry)) {
        return Ok(false);
    }

    let line = match note.map(|note| note.replace(['\n', '\r'], " ")) {
        Some(note) => format!("{entry} # {note}\n"),
        None => format!("{entry}\n"),
    };
    fs::create_dir_all(directory)?;
    fs::write(&file, text + &line)?;

    Ok(true)
}

/// Removes an entry from the directory's own block list. Returns whether it was there.
pub(crate) fn unblock(directory: &Path, entry: &str) -> std::io::Result<bool> {
    let file = directory.join(BLOCKED);
    let text = fs::read_to_string(&file).unwrap_or_default();
    let kept: String = text
        .lines()
        .filter(|line| entry_of(line) != Some(entry))
        .map(|line| format!("{line}\n"))
        .collect();

    if kept.len() == text.len() {
        return Ok(false);
    }
    fs::write(&file, kept)?;

    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_public_list_is_read_past_its_comments() {
        let networks = networks_in(
            "; Spamhaus DROP List 2026/12/02\n\
             203.0.113.0/24 ; SBL123456\n\
             # a FireHOL comment\n\
             \n\
             198.51.100.7\n\
             2001:db8::/32 # documentation\n\
             not-an-address\n",
        );

        assert_eq!(networks.len(), 3);
    }
}
