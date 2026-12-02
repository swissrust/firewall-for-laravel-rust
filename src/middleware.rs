use laravel::container::Inject;
use laravel::http::{Next, Request, Response, middleware};

use crate::firewall::{Firewall, Mode};
use crate::rules::offense_of;

/// Refuses addresses that are banned or on a block list, and counts the request's own offense
/// against its address. In the `detect` mode, it logs what it would refuse and lets it through.
#[middleware]
pub async fn guard(
    firewall: Inject<Firewall>,
    request: Request,
    next: Next,
) -> laravel::Result<Response> {
    let ip = request.ip();

    if firewall.allows(ip) {
        return Ok(next.run(request).await);
    }

    let mode = firewall.mode();

    if let Some(refusal) = firewall.reason_to_refuse(ip) {
        firewall.count_refusal(refusal, ip);
        tracing::info!(target: "firewall", %ip, reason = refusal.as_str(), mode = mode.as_str(), path = request.path(), "refused");

        if mode == Mode::Block {
            laravel::abort!(403);
        }
    } else if let Some(offense) = offense_of(
        request.path(),
        request.uri().query().unwrap_or_default(),
        request.header("user-agent").unwrap_or_default(),
        firewall.traps(),
    ) {
        // A page elsewhere can make a visitor's browser send such a request, with three images
        // for example, so a request the browser marks as sent by another site counts for less.
        // It still counts: the mark is a header, and a scanner can send it too.
        let sent_by_another_site = request.header("sec-fetch-site") == Some("cross-site");
        let banned = firewall.strike(ip, sent_by_another_site);
        firewall.count_offense(offense, ip, banned);
        tracing::warn!(target: "firewall", %ip, offense = offense.as_str(), banned, mode = mode.as_str(), path = request.path(), "offense");

        if mode == Mode::Block {
            laravel::abort!(403);
        }
    }

    Ok(next.run(request).await)
}
