use firewall::{FirewallServiceProvider, SummaryNotification};
use laravel::notification;
use laravel::testing::prelude::*;
use serde_json::{Value, json};

fn configure(test: &'static str) -> Application {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("storage")
        .join(test);
    let _ = std::fs::remove_dir_all(&directory);

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("APP_NAME", "Shop"),
            ("FIREWALL_STORAGE", test),
            ("FIREWALL_MODE", "block"),
            ("FIREWALL_STRIKES", "2"),
            ("FIREWALL_MAIL_TO", "security@shop.example"),
            ("MCP_TOKEN", "agent-agent-agent-agent-agent-agent"),
        ])
        .with_providers(|providers| {
            providers.add(FirewallServiceProvider);
            providers.add(mcp::McpServiceProvider);
        })
        .create()
}

fn counting() -> Application {
    configure("agents-counting")
}

fn mailing() -> Application {
    configure("agents-mailing")
}

fn writing() -> Application {
    let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("storage")
        .join("agents-writing");
    let _ = std::fs::remove_dir_all(&directory);

    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("FIREWALL_STORAGE", "agents-writing"),
            ("FIREWALL_MODE", "block"),
            ("FIREWALL_ALLOW", "198.51.100.200"),
            ("MCP_TOKEN", "agent-agent-agent-agent-agent-agent"),
            ("MCP_ALLOW_WRITES", "true"),
        ])
        .with_providers(|providers| {
            providers.add(FirewallServiceProvider);
            providers.add(mcp::McpServiceProvider);
        })
        .create()
}

fn quiet() -> Application {
    configure("agents-quiet")
}

async fn tool(app: &Application, name: &str, arguments: Value) -> Value {
    let answer: Value = app
        .post("/api/mcp")
        .header("authorization", "Bearer agent-agent-agent-agent-agent-agent")
        .json(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": arguments } }))
        .await
        .assert_ok()
        .json();

    answer["result"].clone()
}

async fn attack(app: &Application) {
    app.get("/.env")
        .with_ip([203, 0, 113, 7])
        .await
        .assert_forbidden();
    app.get("/wp-login.php")
        .with_ip([203, 0, 113, 7])
        .await
        .assert_forbidden();
    app.get("/")
        .with_ip([203, 0, 113, 7])
        .await
        .assert_forbidden();
}

#[laravel::test(app = counting)]
async fn what_the_firewall_did_is_counted_and_told_to_agents(app: Application) {
    attack(&app).await;

    let stats = tool(&app, "firewall_stats", json!({})).await;
    let checked = tool(&app, "firewall_check", json!({ "ip": "203.0.113.7" })).await;
    let banned = tool(&app, "firewall_ban", json!({ "ip": "203.0.113.9" })).await;

    let stats = &stats["structuredContent"];
    assert_eq!(stats["offenses"]["traps"], 2);
    assert_eq!(stats["bans"], 1);
    assert_eq!(stats["refused"]["banned"], 1);
    assert_eq!(
        stats["worst_offenders"][0],
        json!({ "address": "203.0.113.7", "requests": 3 })
    );
    assert_eq!(checked["structuredContent"]["blocked"], true);
    assert!(
        banned.is_null(),
        "banning is off unless MCP_ALLOW_WRITES is on"
    );
}

#[laravel::test(app = mailing)]
async fn the_summary_is_printed_and_mailed(app: Application) {
    let notifications = notification::fake();
    attack(&app).await;

    let report = app.command("firewall:report --mail").await;

    report.assert_successful();
    report.assert_output_contains("for trap paths");
    report.assert_output_contains("203.0.113.7");
    notifications.assert_sent_times::<SummaryNotification>(1);
    notifications.assert_sent_where::<SummaryNotification>(|sent| {
        let mail = sent.mail().expect("an email");

        mail.subject().starts_with("[Shop] Firewall on ")
            && mail.subject().ends_with("1 refused, 2 offenses, 1 bans")
            && mail.text().is_some_and(|text| text.contains("203.0.113.7"))
            && mail
                .html()
                .is_some_and(|html| html.contains("Requests for trap paths"))
    });
}

#[laravel::test(app = quiet)]
async fn a_quiet_day_is_not_mailed_when_asked_not_to(app: Application) {
    let notifications = notification::fake();

    let report = app
        .command("firewall:report --yesterday --mail --unless-quiet")
        .await;

    report.assert_successful();
    report.assert_output_contains("Nothing happened");
    notifications.assert_nothing_sent();
}

#[laravel::test(app = quiet)]
async fn the_skill_is_offered(_app: Application) {
    assert!(
        mcp::skills()
            .iter()
            .any(|(name, contents)| name == "firewall" && contents.contains("firewall:report"))
    );
}

#[laravel::test(app = writing)]
async fn an_agent_is_told_that_an_allowed_address_is_never_banned(app: Application) {
    let allowed = tool(&app, "firewall_ban", json!({ "ip": "198.51.100.200" })).await;
    let banned = tool(
        &app,
        "firewall_ban",
        json!({ "ip": "203.0.113.9", "minutes": 5 }),
    )
    .await;
    let checked = tool(&app, "firewall_check", json!({ "ip": "203.0.113.9" })).await;

    assert_eq!(allowed["isError"], true);
    assert!(
        allowed["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .contains("allow list")
    );
    assert_eq!(banned["structuredContent"]["banned_for_minutes"], 5);
    assert_eq!(checked["structuredContent"]["blocked"], true);
}
