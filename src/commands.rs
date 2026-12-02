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

        std::fs::write(directory.join(file_name_of(address)), list)?;
        console.success(match left_out {
            0 => format!("{address}: {entries} entries."),
            left_out => {
                format!("{address}: {entries} entries. {left_out} private networks were left out.")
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
