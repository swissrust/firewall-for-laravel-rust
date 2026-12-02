---
name: firewall
description: Works with the firewall of a Laravel for Rust application, the firewall-for-laravel-rust package, which recognizes scanners and attacks, bans addresses, and enforces block lists. Use when blocking or unblocking addresses, tuning or debugging the firewall, banning from application code, or reading and mailing its statistics.
---

# Firewall

The firewall is a global middleware. It refuses addresses that are banned or on a block list, and counts trap paths (`/.env`, `/wp-login.php`), attacks in the URL, and scanner user agents against the address they come from.

## Settings

- `FIREWALL_MODE=detect` (the default) only logs what it would refuse. Run it like that first, read the log (target `firewall`), then set `block`.
- `FIREWALL_STRIKES`, `FIREWALL_WINDOW_MINUTES`, `FIREWALL_BAN_MINUTES`: an address is banned after that many offenses within the window.
- `FIREWALL_ALLOW`: addresses and networks never refused. The office and the uptime monitor belong here.
- Behind a proxy or load balancer, configure `middleware.trust_proxies([...])`, or every visitor shares the proxy's address and one offense bans them all.

## Commands

```sh
laravel firewall:list                       # the mode and the block lists
laravel firewall:block 203.0.113.0/24 --note "credential stuffing"
laravel firewall:unblock 203.0.113.0/24
laravel firewall:update                     # downloads the lists in FIREWALL_LISTS
laravel firewall:report --yesterday         # what it did
laravel firewall:report --yesterday --mail --unless-quiet
```

## In code

```rust
firewall::ban(request.ip(), Duration::from_secs(3600)).await?;   // such as after ten failed logins
let blocked = firewall::is_blocked(ip).await?;
let stats = firewall::stats(1).await?;                           // yesterday
```

- Bans live in the memory of the process that made them and run out on their own. `firewall:block` writes to `storage/firewall/blocked.txt`, which every process on the machine reads within seconds.
- Statistics are per day in UTC, kept for 30 days in `storage/firewall/stats`.

## Scheduled, by email

```rust
schedule.command("firewall:report --yesterday --mail --unless-quiet").daily_at("07:00");
```

with `FIREWALL_MAIL_TO=security@example.com`.

## Testing

Send requests with an address: `app.get("/.env").with_ip([203, 0, 113, 7]).await.assert_forbidden()`. Give each test its own `FIREWALL_STORAGE`.

## Agents

With `mcp-for-laravel-rust` registered, agents get `firewall_stats`, `firewall_check`, and with `MCP_ALLOW_WRITES=true`, `firewall_ban`.
