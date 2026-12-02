use std::path::PathBuf;

use laravel::console::{Console, command};
use laravel::http::client;

use crate::config::FirewallConfig;
use crate::lists::{self, BLOCKED};
use crate::network::Network;

/// Block an address or a network until it is unblocked.
#[command("firewall:block")]
pub async fn block(
    /// The address or network, such as 203.0.113.7 or 203.0.113.0/24.
    address: String,
    /// Why, to remember later.
    #[arg(long)]
    note: Option<String>,
    console: &mut Console,
) -> laravel::Result<u8> {
    if Network::parse(&address).is_none() {
        console.error(format!("`{address}` isn't an address or a network."));
        return Ok(1);
    }

    if lists::block(&directory(), &address, note.as_deref())? {
        console.success(format!(
            "{address} is blocked. Running servers pick it up within seconds."
        ));
    } else {
        console.info(format!("{address} was blocked already."));
    }

    Ok(0)
}

/// Remove an address or a network from your block list.
#[command("firewall:unblock")]
pub async fn unblock(
    /// The address or network, as it was blocked.
    address: String,
    console: &mut Console,
) -> laravel::Result<u8> {
    if lists::unblock(&directory(), &address)? {
        console.success(format!("{address} is no longer blocked."));
    } else {
        console.warn(format!("{address} isn't on your block list. Bans run out on their own, and public lists change with `firewall:update`."));
    }

    Ok(0)
}

/// Show the firewall's mode and its block lists.
#[command("firewall:list")]
pub async fn list(console: &mut Console) -> laravel::Result<()> {
    let config = config();
    let directory = directory();
    let count = |list: Option<&str>| {
        list.unwrap_or_default()
            .split(',')
            .filter(|entry| !entry.trim().is_empty())
            .count()
    };

    console.line(format!(
        "Mode: {}{}",
        config.mode,
        if config.enabled {
            ""
        } else {
            " (the firewall is turned off)"
        }
    ));
    console.line(format!(
        "An address is banned for {} minutes after {} offenses within {} minutes.",
        config.ban_minutes, config.strikes, config.window_minutes
    ));
    console.new_line();

    let mut rows = vec![
        [
            "FIREWALL_ALLOW".to_owned(),
            "allow".to_owned(),
            count(config.allow.as_deref()).to_string(),
        ],
        [
            "FIREWALL_BLOCK".to_owned(),
            "block".to_owned(),
            count(config.block.as_deref()).to_string(),
        ],
    ];
    for file in lists::files_in(&directory) {
        let entries = std::fs::read_to_string(&file)
            .as_deref()
            .map(lists::networks_in)
            .unwrap_or_default()
            .len();
        let name = file
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();

        rows.push([name, "block".to_owned(), entries.to_string()]);
    }
    console.table(["List", "Does", "Entries"], rows);

    let blocked = std::fs::read_to_string(directory.join(BLOCKED)).unwrap_or_default();
    if !blocked.trim().is_empty() {
        console.new_line();
        console.line("Blocked by you:");
        blocked
            .lines()
            .for_each(|line| console.line(format!("  {line}")));
    }

    Ok(())
}

/// Download the public block lists named in FIREWALL_LISTS.
#[command("firewall:update")]
pub async fn update(console: &mut Console) -> laravel::Result<u8> {
    let config = config();
    let directory = directory();
    let addresses: Vec<&str> = config
        .lists
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|address| !address.is_empty())
        .collect();

    if addresses.is_empty() {
        console.warn("FIREWALL_LISTS names no list. Set it to the addresses of the lists to download, separated by commas.");
        return Ok(0);
    }

    let mut failed = false;
    std::fs::create_dir_all(&directory)?;

    for address in addresses {
        // Over plain HTTP, anyone on the way could rewrite the list, and with it who gets blocked.
        if !address.starts_with("https://") {
            console.error(format!(
                "{address} isn't an https address. The list wasn't downloaded."
            ));
            failed = true;
            continue;
        }

        let downloaded = client::get(address).ensure_successful().await;
        let text = match &downloaded {
            Ok(list) => list.text(),
            Err(error) => {
                console.error(format!("{address} couldn't be downloaded: {error}"));
                failed = true;
                continue;
            }
        };
        let (list, left_out) = lists::without_private_networks(&text);
        let entries = lists::networks_in(&list).len();

        // A list that suddenly holds nothing is an error page, and must not replace the one in use.
        if entries == 0 {
            console.error(format!(
                "{address} holds no addresses. The list in use was kept."
            ));
            failed = true;
            continue;
        }

        // Written beside and moved into place, so no server ever reads half a list.
        let file = directory.join(file_name_of(address));
        let unfinished = file.with_extension("part");
        std::fs::write(&unfinished, list)?;
        std::fs::rename(&unfinished, file)?;
        console.success(match left_out {
            0 => format!("{address}: {entries} entries."),
            left_out => {
                format!(
                    "{address}: {entries} entries. {left_out} private or too wide networks were left out."
                )
            }
        });
    }

    Ok(u8::from(failed))
}

fn config() -> FirewallConfig {
    laravel::config::config()
        .section::<FirewallConfig>()
        .clone()
}

fn directory() -> PathBuf {
    laravel::config::config().app.storage_path(config().storage)
}

/// A list's file name, from its address: `https://example.com/drop.txt` becomes
/// `list-example.com-drop.txt.txt`.
fn file_name_of(address: &str) -> String {
    let name: String = address
        .split_once("://")
        .map_or(address, |(_, rest)| rest)
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || character == '.' {
                character
            } else {
                '-'
            }
        })
        .collect();

    format!("list-{}.txt", name.trim_matches(['-', '.']))
}

/// Show what the firewall did on a day, or send it by email.
#[command("firewall:report")]
pub async fn report(
    /// Report on yesterday instead of today. Days are counted in UTC.
    #[arg(long)]
    yesterday: bool,
    /// Print the statistics as JSON.
    #[arg(long)]
    json: bool,
    /// Also send the summary by email, to the addresses in FIREWALL_MAIL_TO.
    #[arg(long)]
    mail: bool,
    /// Send the summary to these addresses instead, separated by commas.
    #[arg(long)]
    mail_to: Option<String>,
    /// With --mail or --mail-to, send nothing when nothing happened.
    #[arg(long)]
    unless_quiet: bool,
    console: &mut Console,
) -> laravel::Result<u8> {
    let stats = crate::stats(u64::from(yesterday)).await?;

    if json {
        console.line(serde_json::to_string_pretty(&stats).unwrap_or_default());
    } else if stats.is_quiet() {
        console.line(format!("Nothing happened on {} (UTC).", stats.day));
    } else {
        console.line(format!("The firewall on {} (UTC)", stats.day));
        console.new_line();
        console.table(
            ["Requests", ""],
            [
                [
                    stats.listed.to_string(),
                    "refused, on a block list".to_owned(),
                ],
                [stats.banned.to_string(), "refused, banned".to_owned()],
                [stats.traps.to_string(), "for trap paths".to_owned()],
                [stats.attacks.to_string(), "with an attack".to_owned()],
                [stats.scanners.to_string(), "from scanners".to_owned()],
                [stats.bans.to_string(), "addresses banned".to_owned()],
            ],
        );
        let offenders: Vec<[String; 2]> = stats
            .worst_offenders(10)
            .into_iter()
            .map(|(address, count)| [count.to_string(), address.to_owned()])
            .collect();
        if !offenders.is_empty() {
            console.new_line();
            console.table(["Requests", "From"], offenders);
        }
    }

    if (mail || mail_to.is_some()) && !(unless_quiet && stats.is_quiet()) {
        let addresses = mail_to
            .or_else(|| config().mail_to.clone())
            .unwrap_or_default();
        let recipients: Vec<crate::Recipient> = addresses
            .split(',')
            .map(str::trim)
            .filter(|address| !address.is_empty())
            .map(crate::Recipient::new)
            .collect();
        if recipients.is_empty() {
            console.error(
                "There is nobody to send the summary to. Set FIREWALL_MAIL_TO, or pass --mail-to.",
            );
            return Ok(1);
        }

        laravel::notification::to(&recipients)
            .send(crate::SummaryNotification::new(stats))
            .await?;
        console.success(format!(
            "The summary was sent to {} address(es).",
            recipients.len()
        ));
    }

    Ok(0)
}
