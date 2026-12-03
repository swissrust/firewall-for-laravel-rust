---
name: firewall
description: Works with the firewall of a Laravel for Rust application, the firewall-for-laravel-rust package, a global middleware that recognizes vulnerability scanners and attacks in the URL, bans the addresses they come from, and enforces block lists. Use when asked to block, ban, unblock, or allow an IP address or a network, to stop bots that probe for /.env or /wp-login.php, to ban an address from application code such as after failed logins, to find out why a visitor gets a 403, to tune or debug the firewall behind a proxy or load balancer, to download public block lists, or to read or mail what the firewall refused.
---

# Firewall

The `firewall` crate is a global middleware, first in line. It refuses addresses that are banned or on a block list with `403 Forbidden`, and counts three kinds of offense against the address they come from: `trap` (a path only a scanner asks for, such as `/.env`, `/wp-login.php`, or anything ending in `.php`), `attack` (such as `../` or `union select` in the path or the query string), and `scanner` (a user agent such as `sqlmap`). After `FIREWALL_STRIKES` offenses within the window, the address is banned.

Reach for it to refuse addresses at request time. Not the right tool for:

- limiting how often a route may be called: the framework's rate limiting;
- who may do what: authorization and validation in the application;
- AI crawlers such as GPTBot: `ai-bots-for-laravel-rust`;
- vulnerable dependencies and unsafe settings: `security-for-laravel-rust`;
- a flood of requests: a refused request still reaches the application. That needs a network in front.

## Setting it up

```rust
Application::configure().with_providers(|providers| {
    providers.add(firewall::FirewallServiceProvider);
});
```

| Variable | Default | |
| --- | --- | --- |
| `FIREWALL_MODE` | `detect` | `detect` logs what it would refuse and lets it through. `block` refuses |
| `FIREWALL_STRIKES`, `FIREWALL_WINDOW_MINUTES`, `FIREWALL_BAN_MINUTES` | `3`, `10`, `60` | Banned for 60 minutes after 3 offenses within 10 minutes |
| `FIREWALL_ALLOW` | | Addresses and networks never refused and never counted: the office, the uptime monitor |
| `FIREWALL_BLOCK` | | Addresses and networks always refused |
| `FIREWALL_TRAPS` | | More trap paths, matched as prefixes: `/admin-old,/backup` |
| `FIREWALL_LISTS` | | `https://` addresses of public block lists, for `firewall:update` |
| `FIREWALL_MAIL_TO` | | Who gets `firewall:report --mail` |
| `FIREWALL_ENABLED`, `FIREWALL_STORAGE` | `true`, `firewall` | Off, no request is looked at, and `firewall:report` and the functions below fail. The directory under `storage` |

Lists are separated by commas. Addresses are IPv4 or IPv6, single or as a network: `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`.

Going live is two steps. Stay in `detect` at first, and read the log (target `firewall`; `WARN` lines `offense` with `ip=`, `offense=`, `banned=`, `mode=`, and `path=`; `INFO` lines `refused` with `ip=`, `reason=`, `mode=`, and `path=`). When it names no real visitor, the user sets `FIREWALL_MODE=block`. Don't set `block` for them on a first installation.

## Commands

```sh
laravel firewall:list                        # the mode, the limits, and the block lists
laravel firewall:block 203.0.113.0/24 --note "credential stuffing"
laravel firewall:unblock 203.0.113.0/24
laravel firewall:update                      # downloads the lists in FIREWALL_LISTS; exit status 1 when one failed
laravel firewall:report --yesterday          # what it did; also --json
laravel firewall:report --yesterday --mail --unless-quiet
```

`firewall:block` writes to `storage/firewall/blocked.txt`. Running servers read it again within 15 seconds, without a restart. Any `.txt` file in that directory, one address or network a line, is enforced the same way.

## In code

```rust
use std::time::Duration;

// In a handler, such as after the tenth wrong password:
firewall::ban(request.ip(), Duration::from_secs(3600)).await?;

let refused: bool = firewall::is_blocked(request.ip()).await?;
let yesterday = firewall::stats(1).await?;   // 0 is today, up to 30 days back, in UTC
yesterday.refused();                         // listed + banned
yesterday.offenses();                        // traps + attacks + scanners
yesterday.worst_offenders(10);               // Vec<(&str, u64)>
```

`ban` and `is_blocked` take an `IpAddr`. All three return a `laravel::Result`, and fail when the provider isn't registered or `FIREWALL_ENABLED` is `false`. A ban is enforced in the `block` mode and only logged in `detect`; an address in `FIREWALL_ALLOW` is never banned.

Scheduled, by email:

```rust
schedule.command("firewall:report --yesterday --mail --unless-quiet").daily_at("07:00");
```

## A ban or a block

| | Ban | Block |
| --- | --- | --- |
| Made by | Offenses, `firewall::ban`, `firewall_ban` | `firewall:block`, `FIREWALL_BLOCK`, a list file |
| Lasts | A while, then runs out. A restart forgets it | Until `firewall:unblock`, or until the variable or the file changes |
| Reaches | The process that made it | Every process that reads the storage directory |

`firewall:unblock` doesn't lift a ban. For an address that must never be refused, use `FIREWALL_ALLOW`.

## MCP tools

| Tool | Arguments | |
| --- | --- | --- |
| `firewall_stats` | `days_ago` (a whole number, 0 to 30; today when left out) | `day`, `refused` (`listed`, `banned`), `offenses` (`traps`, `attacks`, `scanners`), `bans`, and `worst_offenders` (`address` and `requests`, 20 at most) |
| `firewall_check` | `ip` (one address, not a network) | `ip` and `blocked`: whether the address is refused right now |
| `firewall_ban` | `ip`, `minutes` (a whole number, 60 by default, 1 to 43200) | Bans in the process that answers, and answers with `ip` and `banned_for_minutes`. Only offered with `MCP_ALLOW_WRITES=true`. Refuses loopback, private, and link-local addresses, and addresses in `FIREWALL_ALLOW` |

`firewall_stats` and `firewall_check` need the ability `firewall.read`, `firewall_ban` needs `firewall.write`. `bans` only counts bans for offenses, not those of `firewall::ban` or `firewall_ban`. For an address in `FIREWALL_ALLOW`, `firewall_ban` answers with an error and bans nothing.

To answer "why does this visitor get a 403": `firewall_check` with their address, then `laravel firewall:list` to see whether a list holds it, then the log for `ip=<address>`. To answer "who attacks us": `firewall_stats`, then propose `firewall:block` for the worst offenders and let the user run it.

## Testing

```rust
app.get("/wp-login.php").with_ip([198, 51, 100, 9]).await.assert_forbidden();
app.get("/").with_ip([203, 0, 113, 7]).await.assert_ok();

app.command("firewall:block 198.51.100.0/24").await.assert_successful();
app.tick("firewall:refresh").await.expect("the tick runs");   // the server reads the lists again
```

Set `FIREWALL_MODE=block` in the test application, and give each test application its own `FIREWALL_STORAGE`, because tests run side by side and share the files.

## Mistakes to avoid

- Turning on `block` behind a proxy before `middleware.trust_proxies([...])` is configured. The firewall judges `request.ip()`; untrusted, that is the proxy, and the first scanner gets every visitor banned. `trust_proxies(["*"])` trusts the proxy that calls the application, which is right with one proxy. With two, such as a CDN in front of a load balancer, it judges the CDN's address: list the networks of both.
- Blocking or banning a private address, the office, or a monitor. Check who an address is before blocking a network.
- Expecting a ban on every server. With several processes or machines, use `firewall:block` and a shared storage directory.
- Expecting `detect` to protect. It only logs, and the statistics then count what it would have refused.
- Adding a route for a trap path. `/wp-admin` or a path ending in `.php` gets real visitors banned; requests for them are refused before routing.
- Lowering `FIREWALL_STRIKES` to 1. One request for an old `.php` bookmark then bans a visitor, and everyone who shares the address.

Offenses in full, public block lists, and limits: see the README sections "Offenses", "Public block lists", "Who gets the strike", and "What it doesn't do".
