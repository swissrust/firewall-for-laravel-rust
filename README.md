# Firewall for Laravel Rust

[![crates.io](https://img.shields.io/crates/v/firewall-for-laravel-rust.svg)](https://crates.io/crates/firewall-for-laravel-rust)
[![docs.rs](https://img.shields.io/docsrs/firewall-for-laravel-rust)](https://docs.rs/firewall-for-laravel-rust)
[![tests](https://github.com/swissrust/firewall-for-laravel-rust/actions/workflows/tests.yml/badge.svg)](https://github.com/swissrust/firewall-for-laravel-rust/actions/workflows/tests.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

A firewall inside your [Laravel for Rust](https://github.com/laravel/rust-framework) application.

Minutes after a site goes online, scanners ask it for `/.env`, `/wp-login.php`, and `/.git/config`. A Rust application serves none of these, which makes them a perfect signal: whoever asks is not a visitor. The firewall recognizes scanners by what they ask for, bans the addresses they come from, and enforces block lists, yours and public ones.

```text
WARN firewall: offense ip=198.51.100.9 offense="trap" banned=false mode="block" path="/.env"
WARN firewall: offense ip=198.51.100.9 offense="trap" banned=false mode="block" path="/wp-login.php"
WARN firewall: offense ip=198.51.100.9 offense="attack" banned=true mode="block" path="/"
INFO firewall: refused ip=198.51.100.9 reason="banned" mode="block" path="/"
```

It needs no proxy in front of the application, no database, and no Redis.

## Installation

```shell
cargo add firewall-for-laravel-rust
```

Register the provider in `src/app.rs`:

```rust
Application::configure().with_providers(|providers| {
    providers.add(firewall::FirewallServiceProvider);
});
```

### Start by detecting

The firewall starts in the `detect` mode: it logs what it would refuse, and refuses nothing. Read the log for a few days. When it names no visitor of yours, turn blocking on:

```ini
FIREWALL_MODE=block
```

### Who gets the strike

An offense counts against the address it came from. That is a limit you should know: whoever gets a visitor's browser, mail client, or a crawler to request three trap addresses gets that address banned, and everyone who shares it. Requests a browser marks as sent by another site (`Sec-Fetch-Site: cross-site`) count ten times less, which covers the common case of a hostile page with three images. They still count, because a scanner can send that header too. If your visitors share few addresses, or user content on a sibling subdomain can embed images, raise `FIREWALL_STRIKES` or stay in the `detect` mode.

### Behind a proxy

The firewall judges the address that `request.ip()` returns. Behind a load balancer, that is the load balancer's address, unless the application trusts the proxy. Name the proxy's networks rather than trusting `*`: with every peer trusted, the address is whatever the first `X-Forwarded-For` entry says, and a visitor writes that. **Configure trusted proxies before you turn blocking on**, or the first scanner gets your own load balancer banned:

```rust
.with_middleware(|middleware, _| {
    middleware.trust_proxies(["10.0.0.0/8"]);
})
```

See "Trusting proxies" in the framework's middleware documentation.

## What it does

A request is checked in this order:

1. **The allow list.** An address in `FIREWALL_ALLOW` is never refused and never counted.
2. **Block lists and bans.** An address that is banned, in `FIREWALL_BLOCK`, or on a list in the storage directory is refused with `403 Forbidden`.
3. **The request itself.** A request that commits an offense is refused, and the offense is counted. After 3 offenses within 10 minutes, the address is banned for 60 minutes.

### Offenses

| Offense | What gives it away |
| --- | --- |
| `trap` | A path only a scanner asks for: `/.env`, `/.git/`, `/.aws/`, `/wp-admin`, `/wp-login`, `/phpmyadmin`, `/cgi-bin/`, `/vendor/phpunit`, and others, and any path that ends in `.php`. |
| `attack` | What an attack leaves in a path or a query string: `../`, `/etc/passwd`, `<script`, `union select`, `${jndi:`, and others. The text is decoded twice first, because attacks hide behind a double encoding. |
| `scanner` | The user agent of a tool that looks for vulnerabilities: `sqlmap`, `nikto`, `nuclei`, `masscan`, `wpscan`, and others. |

Add traps of your own with `FIREWALL_TRAPS`, such as the address of an admin panel you moved elsewhere:

```ini
FIREWALL_TRAPS=/admin-old,/backup
```

The rules look at the path, the query string, and the user agent. They don't read request bodies, so they cost a request a few dozen string comparisons.

## Configuration

| Variable | Default | What it does |
| --- | --- | --- |
| `FIREWALL_ENABLED` | `true` | Whether the firewall looks at requests at all. |
| `FIREWALL_MODE` | `detect` | `detect` logs and lets through. `block` refuses. |
| `FIREWALL_STRIKES` | `3` | How many offenses within the window get an address banned. |
| `FIREWALL_WINDOW_MINUTES` | `10` | The window in which offenses are counted. |
| `FIREWALL_BAN_MINUTES` | `60` | How long an address stays banned. |
| `FIREWALL_ALLOW` | | Addresses and networks that are never refused, separated by commas. Put your office and your uptime monitor here. |
| `FIREWALL_BLOCK` | | Addresses and networks that are always refused. |
| `FIREWALL_TRAPS` | | Paths that count as traps, in addition to the built-in ones. |
| `FIREWALL_LISTS` | | The addresses of public block lists for `firewall:update`. |
| `FIREWALL_STORAGE` | `firewall` | Where the lists are kept, relative to the storage directory. |

Addresses may be IPv4 or IPv6, single or as a network: `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`.

## Commands

```shell
laravel firewall:block 203.0.113.0/24 --note "scans every night"
laravel firewall:unblock 203.0.113.0/24
laravel firewall:list
laravel firewall:update
```

`firewall:block` writes to `storage/firewall/blocked.txt`. Running servers read the file again within 15 seconds, so there is nothing to restart. Servers on several machines need to share the storage directory, or each needs the command run on it.

## Public block lists

Several projects publish the addresses of networks that are known to attack. Name the ones you want, and download them on a schedule:

```ini
FIREWALL_LISTS=https://www.spamhaus.org/drop/drop.txt,https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset
```

```shell
laravel firewall:update
```

```text
https://www.spamhaus.org/drop/drop.txt: 1758 entries.
https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset: 4624 entries. 7 private or too wide networks were left out.
```

- Any text file with one address or network on each line works. Comments after `#` or `;` are ignored.
- Private networks such as `10.0.0.0/8` and `127.0.0.0/8` are left out, and so is every network that contains one. Lists of "bogons" hold them, and behind a proxy they are where your requests come from.
- Networks wider than `/8` (`/16` for IPv6) are left out too. No real network is that wide, and one such line would block a large part of your visitors.
- Only `https://` addresses are downloaded.
- An answer without addresses, such as an error page, never replaces the list in use, and the command exits with status `1`.
- A lookup stays fast with large lists: it costs one hash for each prefix length in the lists, not one comparison for each entry.

**Each list has its own terms.** Read them before you use a list, in particular for commercial use, and don't download more often than its publisher asks. Once a day is plenty for most.

Any file you put into `storage/firewall/` with the extension `.txt` is enforced the same way, so you may also maintain lists with your own tools.

## Banning from your code

Your application knows things the firewall can't, such as a tenth wrong password:

```rust
use std::time::Duration;

firewall::ban(request.ip(), Duration::from_secs(3600)).await?;
```

`firewall::is_blocked(ip)` tells whether an address is refused right now.

## Statistics

The firewall counts what it does by day: the requests it refused, the offenses it saw, the addresses it banned, and who the worst offenders were. In the `detect` mode, these are the requests it would have refused.

```sh
laravel firewall:report
laravel firewall:report --yesterday --json
```

```rust
let yesterday = firewall::stats(1).await?;

yesterday.refused();           // on a block list, or banned
yesterday.offenses();          // traps, attacks, scanners
yesterday.worst_offenders(10); // [("203.0.113.7", 412), ...]
```

Days are counted in UTC, and kept for 30 days in `storage/firewall/stats`. Each process writes its own file every 15 seconds, so the numbers cover every server and worker on the machine.

### By email

With `--mail`, the report is sent to the addresses in `FIREWALL_MAIL_TO`, through the framework's [notifications](https://laravel.com/rust/docs/notifications) and your application's mailer:

```ini
FIREWALL_MAIL_TO=security@example.com,ops@example.com
```

```rust
schedule.command("firewall:report --yesterday --mail --unless-quiet").daily_at("07:00");
```

`--unless-quiet` sends nothing on a day when nothing happened, and `--mail-to` sends to other addresses. To notify your own `User`, or to post to Slack, write a notification in your application and build its email with `firewall::SummaryNotification::new(stats).message()`.

## AI agents

With [MCP for Laravel Rust](https://github.com/swissrust/mcp-for-laravel-rust) in your application, Claude Code and other agents can use the package:

```sh
cargo add mcp-for-laravel-rust
laravel mcp:install
```

| Tool | |
| --- | --- |
| `firewall_stats` | What the firewall did on a day |
| `firewall_check` | Whether an address is refused right now |
| `firewall_ban` | Bans an address for a while. Only with `MCP_ALLOW_WRITES=true`. |

A caller with a token of its own (`MCP_TOKENS`) needs an ability for these tools: `firewall.read` for `firewall_stats`, `firewall_check`; `firewall.write` for `firewall_ban`. The owner of `MCP_TOKEN` and `mcp:serve` at the terminal may call them all.

`mcp:install` also writes a [skill](skills/firewall/SKILL.md) that tells coding agents how to use this package.

## What it doesn't do

- **Bans live in each process's memory.** A restart forgets them, and with several servers, each counts on its own. Entries in the block lists are shared and permanent.
- **It is not a full web application firewall.** It doesn't read request bodies and doesn't know the OWASP rule set. It stops the background noise of the internet cheaply; it doesn't replace validating input and authorizing requests.
- **It can't stop a flood.** A refused request still reaches your application. Against a denial-of-service attack, you need a network in front of it.
- **In the `detect` mode, it protects nothing.** That mode is for reading the log before you trust the rules.

## License

Firewall for Laravel Rust is open-source software licensed under the [MIT license](LICENSE.md).
