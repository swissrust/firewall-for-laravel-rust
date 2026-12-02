use laravel::mail::{Address, Message};
use laravel::notification;
use laravel::notification::ReceivesMail;

use crate::stats::Stats;

/// Someone who receives the firewall's summary by email.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recipient {
    /// The email address.
    pub email: String,
}

impl Recipient {
    /// A recipient with an email address.
    pub fn new(email: impl Into<String>) -> Self {
        Self {
            email: email.into(),
        }
    }
}

impl ReceivesMail for Recipient {
    fn mail_address(&self) -> Option<Address> {
        Some(Address::new(&self.email))
    }
}

/// A day's statistics as a notification, for [`Recipient`]s.
///
/// To notify a type of your own, such as your `User`, write a notification in your application
/// and build its email with [`SummaryNotification::message`].
#[derive(Debug, Clone)]
pub struct SummaryNotification {
    /// What the firewall did.
    pub stats: Stats,
    /// The application's name, for the subject. The default is `APP_NAME`.
    pub application: String,
}

impl SummaryNotification {
    /// A notification about a day of this application's firewall.
    pub fn new(stats: Stats) -> Self {
        Self {
            stats,
            application: laravel::config::config().app.name.clone(),
        }
    }

    /// The summary as an email, with a text and an HTML body. It has no recipient yet.
    pub fn message(&self) -> Message {
        Message::new()
            .subject(self.subject())
            .text(self.text())
            .html(self.html())
    }

    fn subject(&self) -> String {
        let stats = &self.stats;

        match stats.is_quiet() {
            true => format!("[{}] Firewall on {}: quiet", self.application, stats.day),
            false => format!(
                "[{}] Firewall on {}: {} refused, {} offenses, {} bans",
                self.application,
                stats.day,
                stats.refused(),
                stats.offenses(),
                stats.bans
            ),
        }
    }

    fn rows(&self) -> [(&'static str, u64); 6] {
        let stats = &self.stats;

        [
            ("Refused, on a block list", stats.listed),
            ("Refused, banned", stats.banned),
            ("Requests for trap paths", stats.traps),
            ("Requests with an attack", stats.attacks),
            ("Requests from scanners", stats.scanners),
            ("Addresses banned", stats.bans),
        ]
    }

    fn text(&self) -> String {
        if self.stats.is_quiet() {
            return format!("Nothing happened on {} (UTC).\n", self.stats.day);
        }

        let mut text = format!("The firewall on {} (UTC)\n\n", self.stats.day);
        for (label, count) in self.rows() {
            text.push_str(&format!("{count:>8}  {label}\n"));
        }

        let offenders = self.stats.worst_offenders(10);
        if !offenders.is_empty() {
            text.push_str("\nThe addresses with the most requests counted against them\n\n");
            for (address, count) in offenders {
                text.push_str(&format!("{count:>8}  {address}\n"));
            }
        }

        text
    }

    fn html(&self) -> String {
        let cell = "padding:6px 12px 6px 0;border-bottom:1px solid #d1d9e0";
        let mut html = format!(
            "<div style=\"font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;font-size:15px;line-height:1.5;color:#1f2328;max-width:680px\">\
             <p style=\"font-size:17px;margin:0 0 20px\"><strong>The firewall on {} (UTC)</strong></p>",
            escaped(&self.stats.day)
        );

        if self.stats.is_quiet() {
            html.push_str("<p>Nothing happened.</p></div>");
            return html;
        }

        html.push_str("<table style=\"border-collapse:collapse\">");
        for (label, count) in self.rows() {
            html.push_str(&format!(
                "<tr><td style=\"{cell};text-align:right;font-variant-numeric:tabular-nums\"><strong>{count}</strong></td><td style=\"{cell}\">{label}</td></tr>"
            ));
        }
        html.push_str("</table>");

        let offenders = self.stats.worst_offenders(10);
        if !offenders.is_empty() {
            html.push_str(
                "<h2 style=\"font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:#59636e;margin:28px 0 12px\">Most requests counted against</h2><table style=\"border-collapse:collapse\">",
            );
            for (address, count) in offenders {
                html.push_str(&format!(
                    "<tr><td style=\"{cell};text-align:right;font-variant-numeric:tabular-nums\">{count}</td><td style=\"{cell};font-family:ui-monospace,Menlo,monospace\">{}</td></tr>",
                    escaped(address)
                ));
            }
            html.push_str("</table>");
        }

        html.push_str("</div>");
        html
    }
}

#[notification]
impl SummaryNotification {
    fn mail(&self, _recipient: &Recipient) -> Message {
        self.message()
    }
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
