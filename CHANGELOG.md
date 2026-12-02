# Changelog

All notable changes to this package are documented here. The package follows [semantic versioning](https://semver.org).

## 0.2.1

Security fixes.

- A page on another site could get its visitors banned from yours, by making their browsers send three requests that look like attacks. Requests a browser marks as sent by another site (`Sec-Fetch-Site: cross-site`) are still refused, but no longer count toward a ban.
- Offenses and bans of IPv6 addresses are counted by `/64` network. Before, changing the address within one's own network avoided every ban.
- When the firewall's memory is full of running bans, the one that ends first makes room. Before, new addresses were no longer counted.

## 0.2.0

- Statistics by day: refused requests, offenses, bans, and the worst offenders, kept for 30 days. `firewall::stats(days_ago)` reads them.
- `firewall:report` shows them, and with `--mail` sends them to the addresses in `FIREWALL_MAIL_TO`, through the framework's notifications. `SummaryNotification` and `Recipient` send them from your own code.
- Tools for AI agents through `mcp-for-laravel-rust`: `firewall_stats`, `firewall_check`, `firewall_ban`.
- An agent skill, installed by `mcp:install`.

## 0.1.0

- The first version: a middleware that recognizes scanners and attacks, bans the addresses they come from, and enforces allow and block lists; the `detect` and `block` modes; the `firewall:block`, `firewall:unblock`, `firewall:list`, and `firewall:update` commands; and `firewall::ban` for the application's own bans.
