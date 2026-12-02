use std::time::Duration;

use laravel::config::{Config, Env};
use laravel::container::{Inject, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::FirewallConfig;
use crate::firewall::Firewall;
use crate::middleware::guard;

/// The name of the tick that reads changed block lists again, for tests that run it with
/// `app.tick`.
pub(crate) const TICK: &str = "firewall:refresh";

/// How soon a server notices a block list that the console or another process changed.
const REFRESH_EVERY: Duration = Duration::from_secs(15);

/// Registers the firewall: its middleware in front of every request, and its commands.
///
/// With `FIREWALL_ENABLED` off, only the commands are registered.
///
/// ```no_run
/// use laravel::Application;
///
/// Application::configure().with_providers(|providers| {
///     providers.add(firewall::FirewallServiceProvider);
/// });
/// ```
pub struct FirewallServiceProvider;

impl ServiceProvider for FirewallServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.discover(env!("CARGO_CRATE_NAME"));
        crate::tools::register();
        mcp::skill("firewall", include_str!("../skills/firewall/SKILL.md"));

        let config = app.config().section::<FirewallConfig>().clone();
        if !config.enabled {
            return;
        }

        let directory = app.config().app.storage_path(&config.storage);
        app.instance(Firewall::new(&config, directory));

        app.ticks().every(REFRESH_EVERY, refresh).name(TICK);

        // Global and first, so a refused request costs nothing more, and requests that match no
        // route are seen: those are the ones scanners send.
        app.middleware().prepend(guard);
    }
}

async fn refresh(firewall: Inject<Firewall>) -> laravel::Result<()> {
    firewall.refresh();

    Ok(())
}
