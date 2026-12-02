//! Addresses and networks, and a set of them that answers quickly even with a public block list's
//! tens of thousands of entries.

use std::collections::{BTreeSet, HashSet};
use std::net::IpAddr;

/// One address or a network in CIDR notation, such as `203.0.113.0/24`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Network {
    /// The network's address as a number, with the bits outside of the prefix cleared.
    bits: u128,
    prefix: u8,
    v6: bool,
}

impl Network {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.trim().parse::<u8>().ok()?)),
            None => (text, None),
        };
        let address: IpAddr = address.trim().parse().ok()?;
        let (bits, v6, widest) = bits_of(address);
        let prefix = prefix.unwrap_or(widest);

        (prefix <= widest).then(|| Self {
            bits: masked(bits, prefix, widest),
            prefix,
            v6,
        })
    }
}

/// The ranges that aren't routed on the internet: loopback, private, and link-local.
const PRIVATE: [&str; 10] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::/127",
    "fc00::/7",
    "fe80::/10",
];

impl Network {
    /// Whether the network holds addresses that aren't routed on the internet: loopback,
    /// private, or link-local. Public lists of "bogons" hold these, and behind a proxy or in a
    /// container, they are where every request comes from. A wider network that merely contains
    /// such a range counts too.
    pub(crate) fn is_private(&self) -> bool {
        PRIVATE
            .iter()
            .filter_map(|range| Self::parse(range))
            .any(|range| self.overlaps(&range))
    }

    /// Whether the network is wider than any one network on the internet is: an entry like
    /// `128.0.0.0/1` in a list blocks half of all visitors.
    pub(crate) fn is_too_wide(&self) -> bool {
        self.prefix < if self.v6 { 16 } else { 8 }
    }

    fn overlaps(&self, other: &Self) -> bool {
        let widest = if self.v6 { 128 } else { 32 };
        let prefix = self.prefix.min(other.prefix);

        self.v6 == other.v6
            && masked(self.bits, prefix, widest) == masked(other.bits, prefix, widest)
    }
}

fn bits_of(address: IpAddr) -> (u128, bool, u8) {
    match address.to_canonical() {
        IpAddr::V4(address) => (u128::from(u32::from(address)), false, 32),
        IpAddr::V6(address) => (u128::from(address), true, 128),
    }
}

fn masked(bits: u128, prefix: u8, widest: u8) -> u128 {
    match widest - prefix {
        128 => 0,
        cleared => bits >> cleared << cleared,
    }
}

/// A set of networks. A lookup costs one hash for each prefix length in the set, not one
/// comparison for each network.
#[derive(Debug, Clone, Default)]
pub(crate) struct Networks {
    networks: HashSet<Network>,
    prefixes: BTreeSet<(bool, u8)>,
}

impl Networks {
    /// The networks in a list separated by commas. Entries that aren't networks are returned too,
    /// so the caller can say what it ignored.
    pub(crate) fn from_list(list: &str) -> (Self, Vec<String>) {
        let mut networks = Self::default();
        let mut ignored = Vec::new();

        for entry in list
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
        {
            match Network::parse(entry) {
                Some(network) => networks.insert(network),
                None => ignored.push(entry.to_owned()),
            }
        }

        (networks, ignored)
    }

    pub(crate) fn insert(&mut self, network: Network) {
        self.prefixes.insert((network.v6, network.prefix));
        self.networks.insert(network);
    }

    pub(crate) fn contains(&self, address: IpAddr) -> bool {
        let (_, v6, _) = bits_of(address);

        self.contains_exactly(address, v6)
    }

    /// Like `contains`, for an address whose family is known, so that `::` isn't taken for the
    /// IPv4 address it would canonicalize to.
    fn contains_exactly(&self, address: IpAddr, v6: bool) -> bool {
        let (bits, widest) = match address {
            IpAddr::V6(address) if v6 => (u128::from(address), 128),
            address => {
                let (bits, _, widest) = bits_of(address);
                (bits, widest)
            }
        };

        self.prefixes
            .iter()
            .filter(|(prefix_v6, _)| *prefix_v6 == v6)
            .any(|&(_, prefix)| {
                self.networks.contains(&Network {
                    bits: masked(bits, prefix, widest),
                    prefix,
                    v6,
                })
            })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.networks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn a_network_contains_its_addresses_and_no_others() {
        let (networks, ignored) = Networks::from_list(
            "203.0.113.0/24, 198.51.100.7, 2001:db8::/32, 0.0.0.0/0x, nonsense",
        );

        assert!(networks.contains(ip("203.0.113.1")));
        assert!(networks.contains(ip("203.0.113.255")));
        assert!(!networks.contains(ip("203.0.114.1")));
        assert!(networks.contains(ip("198.51.100.7")));
        assert!(!networks.contains(ip("198.51.100.8")));
        assert!(networks.contains(ip("2001:db8:1::5")));
        assert!(!networks.contains(ip("2001:db9::5")));
        assert_eq!(ignored, ["0.0.0.0/0x", "nonsense"]);
        assert_eq!(networks.len(), 3);
    }

    #[test]
    fn an_ipv4_address_seen_as_ipv6_is_the_same_address() {
        let (networks, _) = Networks::from_list("203.0.113.0/24");

        assert!(networks.contains(ip("::ffff:203.0.113.9")));
    }

    #[test]
    fn networks_that_are_not_routed_on_the_internet_are_private() {
        let is_private = |network: &str| Network::parse(network).expect("a network").is_private();

        assert!(is_private("10.0.0.0/8"));
        assert!(is_private("127.0.0.1"));
        assert!(is_private("192.168.0.0/16"));
        assert!(is_private("172.20.0.0/14"));
        assert!(is_private("0.0.0.0/8"));
        assert!(is_private("::1"));
        assert!(is_private("fe80::/10"));
        assert!(!is_private("203.0.113.0/24"));
        assert!(!is_private("172.32.0.0/16"));
        assert!(!is_private("2001:db8::/32"));
    }

    #[test]
    fn a_network_that_contains_a_private_one_is_private_too() {
        let network = |text: &str| Network::parse(text).expect("a network");

        assert!(network("8.0.0.0/5").is_private());
        assert!(network("96.0.0.0/3").is_private());
        assert!(network("160.0.0.0/3").is_private());
        assert!(network("192.0.0.0/8").is_private());
        assert!(network("c000::/2").is_private());
        assert!(network("0.0.0.0/0").is_private());
        assert!(!network("2000::/3").is_private());
        assert!(network("2000::/3").is_too_wide());
        assert!(network("128.0.0.0/7").is_too_wide());
        assert!(!network("203.0.0.0/8").is_too_wide());
        assert!(!network("2001:db8::/32").is_too_wide());
    }

    #[test]
    fn the_widest_and_the_narrowest_networks_work() {
        let (everything, _) = Networks::from_list("0.0.0.0/0, ::/0");
        let (too_wide, ignored) = Networks::from_list("10.0.0.0/33");

        assert!(everything.contains(ip("8.8.8.8")));
        assert!(everything.contains(ip("2001:db8::1")));
        assert_eq!(too_wide.len(), 0);
        assert_eq!(ignored, ["10.0.0.0/33"]);
    }
}
