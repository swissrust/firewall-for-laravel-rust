//! What gives a scanner or an attacker away in a single request.

use std::fmt;

/// Why the firewall counts a request against the address it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offense {
    /// The request asked for a path that only a scanner asks for, such as `/.env` or
    /// `/wp-login.php`.
    Trap,
    /// The request carried an attack, such as a path traversal or an SQL injection.
    Attack,
    /// The request came from a tool that looks for vulnerabilities, by its own user agent.
    Scanner,
}

impl Offense {
    /// The offense's name, such as `trap`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Trap => "trap",
            Self::Attack => "attack",
            Self::Scanner => "scanner",
        }
    }
}

impl fmt::Display for Offense {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Paths a Rust application never serves and scanners always try. Each matches as a prefix.
const TRAPS: [&str; 22] = [
    "/.env",
    "/.git/",
    "/.aws/",
    "/.ssh/",
    "/.svn/",
    "/.hg/",
    "/.ds_store",
    "/.htaccess",
    "/.htpasswd",
    "/.vscode/",
    "/wp-admin",
    "/wp-login",
    "/wp-content",
    "/wp-includes",
    "/xmlrpc",
    "/phpmyadmin",
    "/pma/",
    "/cgi-bin/",
    "/vendor/phpunit",
    "/actuator/",
    "/server-status",
    "/_ignition/",
];

/// What an attack leaves in a path or a query string, after decoding and in lower case.
const ATTACKS: [&str; 14] = [
    "../",
    "..\\",
    "/etc/passwd",
    "/proc/self/",
    "<script",
    "javascript:",
    "union select",
    "union all select",
    "information_schema",
    "sleep(",
    "${jndi:",
    "php://",
    "base64_decode(",
    "/bin/sh",
];

/// The user agents vulnerability scanners announce themselves with.
const SCANNERS: [&str; 12] = [
    "sqlmap",
    "nikto",
    "nuclei",
    "masscan",
    "zgrab",
    "wpscan",
    "nmap",
    "acunetix",
    "dirbuster",
    "gobuster",
    "wfuzz",
    "l9explore",
];

/// The offense a request commits, if any.
pub(crate) fn offense_of(
    path: &str,
    query: &str,
    user_agent: &str,
    traps: &[String],
) -> Option<Offense> {
    let path = decoded(path);
    let query = decoded(query);
    let user_agent = user_agent.to_ascii_lowercase();

    if ATTACKS
        .iter()
        .any(|attack| path.contains(attack) || query.contains(attack))
    {
        Some(Offense::Attack)
    } else if is_trap(&path, traps) {
        Some(Offense::Trap)
    } else if names_a_scanner(&user_agent) {
        Some(Offense::Scanner)
    } else {
        None
    }
}

/// Whether a word of the user agent starts with a scanner's name. A name in the middle of a
/// word, like the `nmap` in `OpenMap`, is somebody else.
fn names_a_scanner(user_agent: &str) -> bool {
    user_agent
        .split(|character: char| !character.is_ascii_alphanumeric())
        .any(|word| SCANNERS.iter().any(|scanner| word.starts_with(scanner)))
}

fn is_trap(path: &str, traps: &[String]) -> bool {
    // A Rust application runs no PHP, so nobody who knows the site asks for a PHP file.
    path.ends_with(".php")
        || TRAPS.iter().any(|trap| path.starts_with(trap))
        || traps.iter().any(|trap| path.starts_with(trap.as_str()))
}

/// The text in lower case with its percent-encoding and `+` undone, twice, because attacks hide
/// behind a double encoding.
fn decoded(text: &str) -> String {
    percent_decoded(&percent_decoded(&text.replace('+', " "))).to_lowercase()
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;

    while at < bytes.len() {
        let byte = bytes
            .get(at + 1..at + 3)
            .filter(|_| bytes[at] == b'%')
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());

        match byte {
            Some(byte) => {
                decoded.push(byte);
                at += 3;
            }
            None => {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
    }

    String::from_utf8_lossy(&decoded).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offense(path: &str, query: &str, user_agent: &str) -> Option<Offense> {
        offense_of(path, query, user_agent, &["/backup".to_owned()])
    }

    #[test]
    fn scanners_are_recognized_by_what_they_ask_for() {
        assert_eq!(offense("/.env", "", ""), Some(Offense::Trap));
        assert_eq!(offense("/.env.production", "", ""), Some(Offense::Trap));
        assert_eq!(offense("/wp-login.php", "", ""), Some(Offense::Trap));
        assert_eq!(offense("/blog/index.PHP", "", ""), Some(Offense::Trap));
        assert_eq!(offense("/.git/config", "", ""), Some(Offense::Trap));
        assert_eq!(offense("/backup/db.sql", "", ""), Some(Offense::Trap));
        assert_eq!(
            offense("/", "", "sqlmap/1.7 (https://sqlmap.org)"),
            Some(Offense::Scanner)
        );
    }

    #[test]
    fn attacks_are_recognized_behind_their_encoding() {
        assert_eq!(
            offense("/files/../../etc/passwd", "", ""),
            Some(Offense::Attack)
        );
        assert_eq!(
            offense("/files", "name=%2e%2e%2fsecret", ""),
            Some(Offense::Attack)
        );
        assert_eq!(
            offense("/files", "name=%252e%252e%252fsecret", ""),
            Some(Offense::Attack)
        );
        assert_eq!(
            offense("/search", "q=1+UNION+SELECT+password", ""),
            Some(Offense::Attack)
        );
        assert_eq!(
            offense("/search", "q=%3Cscript%3Ealert(1)", ""),
            Some(Offense::Attack)
        );
    }

    #[test]
    fn ordinary_requests_commit_no_offense() {
        assert_eq!(offense("/", "", "Mozilla/5.0 (Macintosh)"), None);
        assert_eq!(
            offense("/posts/environment", "q=union+of+selected+works", ""),
            None
        );
        assert_eq!(offense("/docs/php-migration", "page=2", "curl/8.7.1"), None);
        assert_eq!(offense("/100%", "discount=50%25", ""), None);
    }
}
