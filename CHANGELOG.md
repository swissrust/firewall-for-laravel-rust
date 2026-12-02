# Changelog

All notable changes to this package are documented here. The package follows [semantic versioning](https://semver.org).

## 0.2.0

- Statistics by day: refused requests, offenses, bans, and the worst offenders, kept for 30 days. `firewall::stats(days_ago)` reads them.
- `firewall:report` shows them, and with `--mail` sends them to the addresses in `FIREWALL_MAIL_TO`, through the framework's notifications. `SummaryNotification` and `Recipient` send them from your own code.
- Tools for AI agents through `mcp-for-laravel-rust`: `firewall_stats`, `firewall_check`, `firewall_ban`.
- An agent skill, installed by `mcp:install`.

## 0.1.0

- The first version: a middleware that recognizes scanners and attacks, bans the addresses they come from, and enforces allow and block lists; the `detect` and `block` modes; the `firewall:block`, `firewall:unblock`, `firewall:list`, and `firewall:update` commands; and `firewall::ban` for the application's own bans.
