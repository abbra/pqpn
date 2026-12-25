//! `pqpn snippet`: print ready-to-paste SSH, Git, Podman, devcontainer and CI
//! settings for reaching a gateway's network through a profile's local proxy.
//!
//! Nothing is written or executed; the user reviews and pastes the output.
//! Hostnames stay unresolved on the client (`socks5h`, `nc -X 5`), so private
//! names (`dns_suffix`) are resolved by the gateway.

use crate::config::{self, CliError, ClientFile};

/// What to generate.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Kind {
    /// `~/.ssh/config` block routing matching hosts through the proxy.
    Ssh,
    /// Commands setting one repository's HTTP(S) and SSH remotes to use the proxy.
    Git,
    /// Rootless Podman: proxy for pulls and for containers.
    Podman,
    /// `.devcontainer/devcontainer.json` fragment.
    Devcontainer,
    /// GitHub Actions / generic CI job steps with an ephemeral invite.
    Ci,
}

/// Arguments of `pqpn snippet`.
#[derive(Debug, clap::Args)]
pub struct SnippetArgs {
    /// What to generate.
    kind: Kind,
    /// Saved profile name or path (default: `client`).
    profile: Option<String>,
    /// Host pattern for `ssh` (e.g. `*.corp.internal`).
    #[arg(long)]
    host: Option<String>,
    /// Login user for `ssh`.
    #[arg(long)]
    user: Option<String>,
}

/// `pqpn snippet`.
pub fn run(args: &SnippetArgs) -> Result<(), CliError> {
    let name = args.profile.as_deref().unwrap_or("client");
    let path = config::client_profile_path(name);
    let file: ClientFile = if path.is_file() {
        config::load(&path)?
    } else if args.profile.is_some() {
        return Err(format!("profile {} does not exist", path.display()).into());
    } else {
        ClientFile::default()
    };
    let proxy = file.proxy_listen.as_deref().unwrap_or("127.0.0.1:1080");
    print!(
        "{}",
        render(
            args.kind,
            name,
            proxy,
            args.host.as_deref(),
            args.user.as_deref(),
            has_ncat()
        )?
    );
    Ok(())
}

/// Fedora and others ship Nmap's `ncat` as `nc`, which has no `-X`/`-x`; prefer `ncat` when installed.
fn has_ncat() -> bool {
    std::env::var_os("PATH")
        .is_some_and(|p| std::env::split_paths(&p).any(|d| d.join("ncat").is_file()))
}

fn render(
    kind: Kind,
    profile: &str,
    proxy: &str,
    host: Option<&str>,
    user: Option<&str>,
    ncat: bool,
) -> Result<String, CliError> {
    // The `h` in socks5h means the name is sent to the proxy, never resolved locally.
    let (via, other) = if ncat {
        (
            format!("ncat --proxy-type socks5 --proxy {proxy} %h %p"),
            format!("nc -X 5 -x {proxy} %h %p"),
        )
    } else {
        (
            format!("nc -X 5 -x {proxy} %h %p"),
            format!("ncat --proxy-type socks5 --proxy {proxy} %h %p"),
        )
    };
    let preamble = format!(
        "# Needs the proxy running: `pqpn connect {profile}` (proxy mode, listening on {proxy}).\n\
         # Alternative with no proxy: `pqpn run {profile} -- COMMAND` runs COMMAND in a private\n\
         # network namespace where the tunnel is the network.\n\n"
    );
    let body = match kind {
        Kind::Ssh => {
            let host = host.ok_or("--host is required for ssh (e.g. --host '*.corp.internal')")?;
            let user_line = user.map_or(String::new(), |u| format!("    User {u}\n"));
            format!(
                "# Add to ~/.ssh/config\nHost {host}\n{user_line}    ProxyCommand {via}\n\
                 # The other netcat flavour (`nc -X` is OpenBSD netcat, `ncat` is Nmap's):\n\
                 #   ProxyCommand {other}\n"
            )
        }
        Kind::Git => format!(
            "# Run inside the repository; settings stay in its .git/config.\n\
             git config http.proxy socks5h://{proxy}\n\
             git config core.sshCommand \"ssh -o 'ProxyCommand {via}'\"\n\
             # Undo:\n\
             #   git config --unset http.proxy\n\
             #   git config --unset core.sshCommand\n\
             # http.proxy applies to every https remote of this repository; to proxy one host\n\
             # only, use `git config --global http.https://HOST/.proxy socks5h://{proxy}`.\n"
        ),
        Kind::Podman => format!(
            "# Pulls and builds (registry behind the gateway):\n\
             # Podman is written in Go, which ignores ALL_PROXY and reads HTTPS_PROXY/HTTP_PROXY.\n\
             export HTTPS_PROXY=socks5h://{proxy} HTTP_PROXY=socks5h://{proxy}\n\
             podman pull REGISTRY/IMAGE\n\n\
             # Containers: rootless Podman's default network cannot reach the host's 127.0.0.1.\n\
             # Either share the host network ...\n\
             podman run --network=host -e ALL_PROXY=socks5h://{proxy} -e HTTPS_PROXY=socks5h://{proxy} IMAGE\n\
             # ... or run the whole Podman client in the tunnel's namespace:\n\
             pqpn run {profile} -- podman run IMAGE\n"
        ),
        Kind::Devcontainer => format!(
            "// Merge into .devcontainer/devcontainer.json. The container shares the host\n\
             // network so it can reach the proxy on 127.0.0.1.\n\
             {{\n  \"runArgs\": [\"--network=host\"],\n  \"containerEnv\": {{\n    \
             \"ALL_PROXY\": \"socks5h://{proxy}\",\n    \"HTTPS_PROXY\": \"socks5h://{proxy}\",\n    \"NO_PROXY\": \"localhost,127.0.0.1\"\n  }}\n}}\n"
        ),
        Kind::Ci => format!(
            "# Never copy a developer's identity into CI. Mint a one-time invite per run on the\n\
             # gateway and store it as the secret PQPN_INVITE:\n\
             #   pqpn invite --name ci-$RUN_ID --ttl 60        (minutes; or: pqpn manage invites create)\n\
             # Then, in the job (GitHub Actions shown):\n\
             - name: Join private network\n  env:\n    PQPN_INVITE: ${{{{ secrets.PQPN_INVITE }}}}\n  run: |\n    \
             # The invite and the answer; `printf` is part of the shell, so neither shows in `ps`.\n    \
             printf '%s\\nyes\\n' \"$PQPN_INVITE\" | pqpn join --name ci\n    \
             pqpn connect ci &\n    \
             sleep 3\n\
             - name: Build\n  env:\n    ALL_PROXY: socks5h://{proxy}\n    HTTPS_PROXY: socks5h://{proxy}\n  run: make test\n\
             # Remove the device afterwards: pqpn manage peers remove <id>\n"
        ),
    };
    Ok(format!("{preamble}{body}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_needs_a_host_and_names_stay_unresolved_locally() {
        assert!(render(Kind::Ssh, "work", "127.0.0.1:1080", None, None, false).is_err());
        let out = render(
            Kind::Ssh,
            "work",
            "127.0.0.1:9",
            Some("*.corp"),
            Some("al"),
            false,
        )
        .unwrap();
        assert!(out.contains("Host *.corp"), "{out}");
        assert!(out.contains("User al"), "{out}");
        assert!(out.contains("nc -X 5 -x 127.0.0.1:9 %h %p"), "{out}");
        let ncat = render(Kind::Ssh, "work", "127.0.0.1:9", Some("h"), None, true).unwrap();
        assert!(
            ncat.contains("\n    ProxyCommand ncat --proxy-type socks5 --proxy 127.0.0.1:9 %h %p"),
            "{ncat}"
        );
        let git = render(Kind::Git, "work", "127.0.0.1:9", None, None, false).unwrap();
        assert!(git.contains("socks5h://127.0.0.1:9"), "{git}");
        assert!(!git.contains("socks5://"), "{git}");
    }
}
