//! What AI agents can do with the firewall, through the application's MCP server.

use std::net::IpAddr;
use std::time::Duration;

use mcp::Tool;
use serde_json::json;

pub(crate) fn register() {
    mcp::register(
        Tool::new(
            "firewall_stats",
            "What the application's firewall did on a day: how many requests it refused and why, how many \
             attacks, scanners, and trap requests it saw, how many addresses it banned, and the worst offenders.",
        )
        .optional_integer("days_ago", "`0` for today, `1` for yesterday, up to 30. Days are counted in UTC.")
        .requires("firewall.read")
        .handle(|arguments| async move {
            let stats = crate::stats(arguments["days_ago"].as_u64().unwrap_or(0)).await.map_err(|error| error.to_string())?;
            let worst: Vec<_> =
                stats.worst_offenders(20).into_iter().map(|(address, count)| json!({ "address": address, "requests": count })).collect();

            Ok(json!({
                "day": stats.day,
                "refused": { "listed": stats.listed, "banned": stats.banned },
                "offenses": { "traps": stats.traps, "attacks": stats.attacks, "scanners": stats.scanners },
                "bans": stats.bans,
                "worst_offenders": worst,
            }))
        }),
    );

    mcp::register(
        Tool::new("firewall_check", "Whether the firewall refuses an IP address right now: it is banned or on a block list.")
            .text("ip", "The IP address.")
            .requires("firewall.read")
            .handle(|arguments| async move {
                let ip = address(&arguments["ip"])?;
                let blocked = crate::is_blocked(ip).await.map_err(|error| error.to_string())?;

                Ok(json!({ "ip": ip.to_string(), "blocked": blocked }))
            }),
    );

    mcp::register(
        Tool::new(
            "firewall_ban",
            "Bans an IP address for a while, in the process that answers. For a block that lasts and reaches \
             every server, the person runs `firewall:block`.",
        )
        .text("ip", "The IP address.")
        .optional_integer("minutes", "How long, in minutes. 60 when left out.")
        .writes()
        .requires("firewall.write")
        .handle(|arguments| async move {
            let ip = address(&arguments["ip"])?;
            if !is_public(ip) {
                return Err(format!("`{ip}` is a loopback, private, or link-local address. Banning it could lock out the application's own proxy."));
            }
            if laravel::container::resolve::<crate::firewall::Firewall>().await.map_err(|error| error.to_string())?.allows(ip) {
                return Err(format!("`{ip}` is on the allow list (`FIREWALL_ALLOW`). The firewall never bans it."));
            }
            let minutes = arguments["minutes"].as_u64().unwrap_or(60).clamp(1, 60 * 24 * 30);
            crate::ban(ip, Duration::from_secs(minutes * 60)).await.map_err(|error| error.to_string())?;

            Ok(json!({ "ip": ip.to_string(), "banned_for_minutes": minutes }))
        }),
    );
}

fn is_public(ip: IpAddr) -> bool {
    crate::network::Network::parse(&ip.to_string()).is_some_and(|network| !network.is_private())
}

fn address(value: &serde_json::Value) -> Result<IpAddr, String> {
    let text = value.as_str().unwrap_or_default();

    text.trim()
        .parse()
        .map_err(|_| format!("`{text}` isn't an IP address."))
}
