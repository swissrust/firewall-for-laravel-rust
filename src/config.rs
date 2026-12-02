use laravel::config::Section;

/// The firewall's configuration, read from the `FIREWALL_*` environment variables.
#[derive(Debug, Clone, Section)]
pub struct FirewallConfig {
    /// Whether the firewall looks at requests at all.
    #[env("FIREWALL_ENABLED", default = true)]
    pub enabled: bool,
    /// `detect` logs what the firewall would block and blocks nothing. `block` refuses it.
    #[env("FIREWALL_MODE", default = "detect".to_owned())]
    pub mode: String,
    /// How many offenses an address may commit within the window before it is banned.
    #[env("FIREWALL_STRIKES", default = 3)]
    pub strikes: u32,
    /// The window in which offenses are counted, in minutes.
    #[env("FIREWALL_WINDOW_MINUTES", default = 10)]
    pub window_minutes: u64,
    /// How long an address stays banned, in minutes.
    #[env("FIREWALL_BAN_MINUTES", default = 60)]
    pub ban_minutes: u64,
    /// Addresses and networks the firewall never refuses, separated by commas, such as
    /// `203.0.113.7, 10.0.0.0/8`. Put your office and your uptime monitor here.
    #[env("FIREWALL_ALLOW")]
    pub allow: Option<String>,
    /// Addresses and networks the firewall always refuses, separated by commas.
    #[env("FIREWALL_BLOCK")]
    pub block: Option<String>,
    /// Paths that only a scanner asks for, in addition to the built-in ones, separated by commas.
    /// A path matches when the request's path starts with it.
    #[env("FIREWALL_TRAPS")]
    pub traps: Option<String>,
    /// The addresses of public block lists that `firewall:update` downloads, separated by commas.
    #[env("FIREWALL_LISTS")]
    pub lists: Option<String>,
    /// Where the block lists are kept, relative to the storage directory.
    #[env("FIREWALL_STORAGE", default = "firewall".to_owned())]
    pub storage: String,
    /// Who receives the summary by email when `firewall:report` runs with `--mail`: one or more
    /// addresses, separated by commas.
    #[env("FIREWALL_MAIL_TO")]
    pub mail_to: Option<String>,
}
