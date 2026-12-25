//! `nm-pqpn-auth-dialog`: tells the desktop what to ask when a connection
//! needs a secret, for example the passphrase or PIN of a `kuipa` device key.
//!
//! GNOME Shell and nm-applet run this program and show a dialog of their own
//! ("external UI mode"): the question goes to standard output as a key file.
//! It never sees the answer.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::BufRead;
use std::process::ExitCode;

const MESSAGE_HINT: &str = "x-vpn-message:";

#[derive(Debug, Default, PartialEq, Eq)]
struct Request {
    name: String,
    /// `NetworkManager`'s hints: the secrets wanted, and a message.
    hints: Vec<String>,
    may_ask: bool,
    external_ui: bool,
}

fn parse(args: &[String]) -> Request {
    let mut request = Request::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-n" | "--name" => request.name = args.next().cloned().unwrap_or_default(),
            "-t" | "--hint" => request.hints.extend(args.next().cloned()),
            "-i" | "--allow-interaction" => request.may_ask = true,
            "--external-ui-mode" => request.external_ui = true,
            "-u" | "--uuid" | "-s" | "--service" => drop(args.next()),
            _ => {}
        }
    }
    request
}

/// The connection's `vpn.data` items asking for a secret at every start.
/// Secrets passed along are ignored: this program has no use for them.
/// Stops at `DONE`: the desktop keeps the pipe open until this program ends.
fn always_asked(input: impl BufRead) -> Vec<String> {
    let mut key = String::new();
    let mut wanted = Vec::new();
    for line in input.lines().map_while(Result::ok) {
        if line == "DONE" {
            break;
        } else if let Some(k) = line.strip_prefix("DATA_KEY=") {
            k.clone_into(&mut key);
        } else if let Some(value) = line.strip_prefix("DATA_VAL=")
            && let Some(secret) = key.strip_prefix("kuipa-ask-")
            && matches!(value.trim(), "yes" | "true" | "1")
        {
            wanted.push(format!("kuipa-{secret}"));
        }
    }
    wanted
}

/// `text` as a value in a `GKeyFile`.
fn escape(text: &str) -> String {
    text.trim()
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

fn label(secret: &str) -> &'static str {
    match secret {
        "kuipa-passphrase" => "Passphrase",
        "kuipa-passkey-pin" => "Security key PIN",
        "kuipa-password" => "Password",
        _ => "Answer",
    }
}

/// What to show; empty if there is nothing to ask.
fn question(request: &Request, always: &[String]) -> String {
    let mut message = "";
    let mut wanted: Vec<&str> = Vec::new();
    for hint in &request.hints {
        if let Some(text) = hint.strip_prefix(MESSAGE_HINT) {
            message = text.trim().trim_end_matches(':');
        } else if hint.starts_with("kuipa-") {
            wanted.push(hint);
        }
    }
    let one = wanted.len() == 1;
    if wanted.is_empty() {
        wanted.extend(always.iter().map(String::as_str));
    }
    if wanted.is_empty() || !request.may_ask {
        return String::new();
    }
    let mut out = format!(
        "[VPN Plugin UI]\nVersion=2\nTitle=Open the Key\nDescription={}\n",
        escape(&format!(
            "“{}” uses a protected key. Enter what opens it.",
            request.name
        ))
    );
    for secret in wanted {
        // What kuipa asked says more than the name of the secret.
        let label = if one && !message.is_empty() {
            message
        } else {
            label(secret)
        };
        let _ = write!(
            out,
            "\n[{secret}]\nValue=\nLabel={}\nIsSecret=true\nShouldAsk=true\n",
            escape(label)
        );
    }
    out
}

/// Entry point when invoked as `nm-pqpn-auth-dialog`.
pub fn main(args: &[OsString]) -> ExitCode {
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let request = parse(&args);
    let always = always_asked(std::io::stdin().lock());
    if !request.external_ui {
        eprintln!("nm-pqpn-auth-dialog: only for desktops that show the dialog themselves");
        return ExitCode::FAILURE;
    }
    print!("{}", question(&request, &always));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(args: &[&str]) -> Request {
        parse(&args.iter().map(ToString::to_string).collect::<Vec<_>>())
    }

    #[test]
    fn asks_what_the_running_connection_wants() {
        let asked = request(&[
            "-u",
            "x",
            "-n",
            "wo\nrk",
            "-s",
            "org.x",
            "--external-ui-mode",
            "-i",
            "-t",
            "kuipa-passkey-pin",
            "-t",
            "x-vpn-message:Security key\nPIN:",
        ]);
        assert!(asked.external_ui);
        let text = question(&asked, &[]);
        assert!(text.starts_with("[VPN Plugin UI]\nVersion=2\n"));
        assert!(text.contains("“wo\\nrk”"));
        assert!(text.contains("\n[kuipa-passkey-pin]\nValue=\nLabel=Security key\\nPIN\n"));
        assert_eq!(text.matches("ShouldAsk=true").count(), 1);
    }

    #[test]
    fn stays_silent_when_nothing_is_wanted_or_asking_is_not_allowed() {
        assert_eq!(question(&request(&["-i"]), &[]), "");
        assert_eq!(question(&request(&["-t", "kuipa-passphrase"]), &[]), "");
    }

    #[test]
    fn connections_may_ask_at_every_start() {
        let input = "DATA_KEY=kuipa-ask-passphrase\nDATA_VAL=yes\n\nDATA_KEY=kuipa-ask-passkey-pin\n\
                     DATA_VAL=no\n\nSECRET_KEY=a\nSECRET_VAL=b\n\nDONE\n\nrest";
        let always = always_asked(input.as_bytes());
        assert_eq!(always, ["kuipa-passphrase"]);
        assert!(
            question(&request(&["-i"]), &always)
                .contains("[kuipa-passphrase]\nValue=\nLabel=Passphrase\n")
        );
    }
}
