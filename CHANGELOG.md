# Changelog

## 2.0.0

- Needs Laravel for Rust 0.2 and MCP for Laravel Rust 2. An application on Laravel for Rust 0.1 stays on version 1 of this package. Nothing else changes: no code or configuration of an application needs to be touched for this package.

All notable changes to this package are documented here. The package follows [semantic versioning](https://semver.org).

## 1.1.1

- `firewall_ban` answers with an error for an address on the allow list. Before, it reported a ban that never happened.
- `days_ago` of `firewall_stats` and `minutes` of `firewall_ban` are declared as whole numbers. Before, `1.0` was read as the default without a word.

## 1.1.0

- The tools for agents need an ability from callers with a token of their own: `firewall.read` for `firewall_stats`, `firewall_check`; `firewall.write` for `firewall_ban`. Nothing changes for `MCP_TOKEN` and for `mcp:serve`.
- Needs MCP for Laravel Rust 1.2.

## 1.0.1

Security fixes from an audit of the package, and the first version numbered as stable.

- A scanner could avoid every ban by sending `Sec-Fetch-Site: cross-site` itself, since 0.2.1 never counted such requests. They count again, against a limit ten times as high.
- `firewall:update` kept a network that merely contained a private one, such as `8.0.0.0/5`, and networks as wide as `128.0.0.0/1`. Both are left out now. A list must be served over `https://`, and is moved into place whole, so no server reads half of it.
- The `firewall_ban` tool refuses loopback, private, and link-local addresses.
- A scanner's name is matched at the start of a word, so `OpenMap` is no longer taken for `nmap`.
- The README says who can cause a strike, and to name proxy networks instead of trusting `*`.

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
