use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use firewall::FirewallServiceProvider;
use laravel::foundation::ApplicationBuilder;
use laravel::http::{Request, client};
use laravel::testing::prelude::*;

const VISITOR: [u8; 4] = [203, 0, 113, 7];
const SCANNER: [u8; 4] = [198, 51, 100, 9];

/// Each test keeps its lists in a directory of its own, because tests run side by side.
fn storage_of(test: &str) -> PathBuf {
    let directory = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("storage")
        .join(test);
    let _ = fs::remove_dir_all(&directory);

    directory
}

fn configure(test: &'static str, envs: &[(&'static str, &'static str)]) -> ApplicationBuilder {
    storage_of(test);
    let mut all = vec![
        (
            "APP_KEY",
            "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ),
        ("FIREWALL_STORAGE", test),
        ("FIREWALL_STRIKES", "2"),
    ];
    all.extend_from_slice(envs);

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(all)
        .with_providers(|providers| {
            providers.add(FirewallServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.get("/", welcome);
                route.post("/login", login);
            });
        })
}

async fn welcome() -> &'static str {
    "Welcome"
}

/// A login that bans the address after a wrong password, as an application would after several.
async fn login(request: Request) -> laravel::Result<String> {
    firewall::ban(request.ip(), Duration::from_secs(60)).await?;

    Ok(format!(
        "blocked: {}",
        firewall::is_blocked(request.ip()).await?
    ))
}

fn detecting() -> Application {
    configure("detecting", &[]).create()
}

fn blocking() -> Application {
    configure("blocking", &[("FIREWALL_MODE", "block")]).create()
}

fn blocking_with_lists() -> Application {
    configure(
        "blocking-with-lists",
        &[
            ("FIREWALL_MODE", "block"),
            ("FIREWALL_BLOCK", "198.51.100.0/24"),
            ("FIREWALL_ALLOW", "198.51.100.9"),
        ],
    )
    .create()
}

fn blocking_from_the_console() -> Application {
    configure("blocking-from-the-console", &[("FIREWALL_MODE", "block")]).create()
}

fn blocking_from_public_lists() -> Application {
    configure(
        "blocking-from-public-lists",
        &[
            ("FIREWALL_MODE", "block"),
            (
                "FIREWALL_LISTS",
                "https://lists.example/drop.txt, https://lists.example/broken.txt",
            ),
        ],
    )
    .create()
}

fn turned_off() -> Application {
    configure(
        "turned-off",
        &[("FIREWALL_ENABLED", "false"), ("FIREWALL_MODE", "block")],
    )
    .create()
}

#[laravel::test(app = detecting)]
async fn nothing_is_refused_while_the_firewall_only_detects(app: Application) {
    for _ in 0..5 {
        app.get("/.env").with_ip(SCANNER).await.assert_not_found();
    }

    app.get("/").with_ip(SCANNER).await.assert_ok();
}

#[laravel::test(app = blocking)]
async fn an_offense_is_refused_and_repeated_offenses_get_the_address_banned(app: Application) {
    app.get("/").with_ip(SCANNER).await.assert_ok();

    app.get("/wp-login.php")
        .with_ip(SCANNER)
        .await
        .assert_forbidden();
    app.get("/").with_ip(SCANNER).await.assert_ok();

    app.get("/?file=../../etc/passwd")
        .with_ip(SCANNER)
        .await
        .assert_forbidden();
    app.get("/").with_ip(SCANNER).await.assert_forbidden();

    app.get("/").with_ip(VISITOR).await.assert_ok();
}

#[laravel::test(app = blocking)]
async fn a_visitor_is_not_banned_for_requests_another_site_made_their_browser_send(
    app: Application,
) {
    for _ in 0..5 {
        app.get("/?file=../../etc/passwd")
            .with_ip(VISITOR)
            .header("sec-fetch-site", "cross-site")
            .await
            .assert_forbidden();
    }

    app.get("/").with_ip(VISITOR).await.assert_ok();
}

#[laravel::test(app = blocking)]
async fn a_scanner_does_not_escape_its_ban_by_claiming_another_site_sent_it(app: Application) {
    for _ in 0..20 {
        app.get("/.env")
            .with_ip(SCANNER)
            .header("sec-fetch-site", "cross-site")
            .await
            .assert_forbidden();
    }

    app.get("/").with_ip(SCANNER).await.assert_forbidden();
    app.get("/").with_ip(VISITOR).await.assert_ok();
}

#[laravel::test(app = blocking)]
async fn the_application_can_ban_an_address_itself(app: Application) {
    app.post("/login")
        .with_ip(SCANNER)
        .await
        .assert_ok()
        .assert_see("blocked: true");

    app.get("/").with_ip(SCANNER).await.assert_forbidden();
    app.get("/").with_ip(VISITOR).await.assert_ok();
}

#[laravel::test(app = blocking_with_lists)]
async fn a_blocked_network_is_refused_except_for_its_allowed_addresses(app: Application) {
    app.get("/")
        .with_ip([198, 51, 100, 10])
        .await
        .assert_forbidden();
    app.get("/").with_ip(SCANNER).await.assert_ok();
    app.get("/.env").with_ip(SCANNER).await.assert_not_found();
    app.get("/").with_ip(VISITOR).await.assert_ok();
}

#[laravel::test(app = blocking_from_the_console)]
async fn an_address_blocked_from_the_console_is_refused_by_the_running_server(app: Application) {
    app.get("/").with_ip(SCANNER).await.assert_ok();

    app.command("firewall:block 198.51.100.0/24 --note \"scans every night\"")
        .await
        .assert_successful();
    app.tick("firewall:refresh").await.expect("the tick runs");

    app.get("/").with_ip(SCANNER).await.assert_forbidden();
    app.command("firewall:list")
        .await
        .assert_successful()
        .assert_output_contains("Mode: block")
        .assert_output_contains("blocked.txt")
        .assert_output_contains("198.51.100.0/24 # scans every night");

    app.command("firewall:unblock 198.51.100.0/24")
        .await
        .assert_successful();
    app.tick("firewall:refresh").await.expect("the tick runs");

    app.get("/").with_ip(SCANNER).await.assert_ok();
    app.command("firewall:block not-an-address")
        .await
        .assert_exit_code(1);
}

#[laravel::test(app = blocking_from_public_lists)]
async fn public_lists_are_downloaded_and_an_empty_answer_never_replaces_one(app: Application) {
    let _http = client::fake()
        .with(
            "lists.example/drop.txt",
            "; A list in the format of Spamhaus DROP\n198.51.100.0/24 ; SBL1\n192.0.2.0/24 ; SBL2\n127.0.0.0/8\n10.0.0.0/8\n",
        )
        .with("lists.example/broken.txt", "<html>Service unavailable</html>");

    app.command("firewall:update")
        .await
        .assert_exit_code(1)
        .assert_error_output_contains(
            "https://lists.example/drop.txt: 2 entries. 2 private or too wide networks were left out.",
        )
        .assert_error_output_contains("https://lists.example/broken.txt holds no addresses.");
    app.tick("firewall:refresh").await.expect("the tick runs");

    app.get("/").with_ip(SCANNER).await.assert_forbidden();
    app.get("/").with_ip(VISITOR).await.assert_ok();
    app.get("/").with_ip([10, 0, 0, 1]).await.assert_ok();
}

#[laravel::test(app = turned_off)]
async fn a_firewall_that_is_turned_off_looks_at_nothing(app: Application) {
    for _ in 0..3 {
        app.get("/.env").with_ip(SCANNER).await.assert_not_found();
    }

    app.get("/").with_ip(SCANNER).await.assert_ok();
    app.command("firewall:list")
        .await
        .assert_successful()
        .assert_output_contains("the firewall is turned off");
}
