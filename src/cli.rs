use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "pazz",
    version,
    about = "Guardrails between AI agents and your secrets: they use credentials without seeing them"
)]
pub struct Cli {
    /// Vault to use. Without a terminal this must be the vault bound to the current directory.
    #[arg(long, global = true, env = "PAZZ_VAULT")]
    pub vault: Option<String>,
    /// Environment (dev, test, prod, …); `none` for shared values only. Default: the directory's (`pazz env set`)
    #[arg(long = "env", global = true, env = "PAZZ_ENV", value_name = "ENV")]
    pub environment: Option<String>,
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Create a store, or clone one with --remote; -p sets recipients for a subfolder
    Init {
        /// Clone this vault repo instead of creating one
        #[arg(long)]
        remote: Option<String>,
        /// Extra age recipients (public keys)
        #[arg(short, long)]
        recipient: Vec<String>,
        /// Subfolder or @env whose recipients -r sets
        #[arg(short, long)]
        path: Option<String>,
        /// Create a private GitHub repo via gh and push (name defaults to pazz-vault-VAULT)
        #[arg(long, num_args = 0..=1, value_name = "REPO")]
        github: Option<Option<String>>,
        /// With --remote: refuse the vault unless its signers and readers match this
        /// (`pazz trust fingerprint` on a machine you trust)
        #[arg(long, requires = "remote")]
        fingerprint: Option<String>,
    },
    /// Decrypt identity once and keep it in a background agent
    Unlock {
        /// e.g. 30m, 8h, 3600
        #[arg(long, default_value = "8h")]
        ttl: String,
        /// Unlock every vault (asks for each passphrase)
        #[arg(long)]
        all: bool,
    },
    /// Stop the agent and discard the key from memory
    Lock {
        #[arg(long)]
        all: bool,
    },
    /// Show which vaults are unlocked
    Status,
    /// The secrets this project lists under [needs] in pazz.toml, and which are missing
    Needs,
    /// Set a setting in the project's pazz.toml: a plain value every `pazz run` gets (a port, a URL,
    /// a flag), committed with the code. Never a secret: values that look like one are refused
    Set {
        /// The variable (PORT, APP_URL)
        name: String,
        value: String,
        /// Store a value that looks like a secret but isn't (not for agents)
        #[arg(long)]
        force: bool,
    },
    /// Remove a setting from pazz.toml
    Unset { name: String },
    /// The settings a `pazz run` here gets, for this environment
    Settings,
    /// Check the vault, this directory and the agents' setup, and say what to fix
    Doctor,
    /// Manage vaults (separate repo, identity and passphrase each)
    Vault {
        #[command(subcommand)]
        cmd: VaultCmd,
    },
    /// Bind a directory (and everything below it) to a vault
    Bind {
        vault: String,
        path: Option<std::path::PathBuf>,
    },
    /// Remove a directory binding
    Unbind { path: Option<std::path::PathBuf> },
    /// Print the vault that applies to the current directory (--scope: the scope name instead)
    Which {
        #[arg(long)]
        scope: bool,
    },
    /// Environments: per-directory defaults and which ones agents may never use
    #[command(
        after_help = "Layout: shared values (no @env) reach every environment and agents, so keep them dev-grade.\nA credential goes in the most sensitive environment it can reach: one that can touch prod\ngoes in @prod (`pazz --env prod insert NAME`), even if dev uses it too. Protected by default:\nprod, production, live; protect any other with real data or systems, for the whole team with\n`pazz env protect uat --team`. Protected keeps agents out; to keep people out of prod too, give it\nits own readers: `pazz init -p @prod -r <key>`. For agents debugging prod, a read-only credential\nin an open environment (`--env prod-ro`). See docs/environments.md."
    )]
    Env {
        #[command(subcommand)]
        cmd: EnvCmd,
    },
    /// What this project's `pazz claude` sessions may do beyond the defaults (kept in your config)
    Allow {
        #[command(subcommand)]
        cmd: AllowCmd,
    },
    /// From a sandboxed session: ask the person to allow something the sandbox blocks; they answer in a dialog
    RequestAccess {
        /// What to allow, all in one dialog: `host NAME` (repeatable), `tls-compat` and/or `local-ports`
        /// (a dev server); `gh` needs
        /// `host api.github.com tls-compat`
        #[arg(required = true, num_args = 1..)]
        grants: Vec<String>,
        /// What it is for; shown in the dialog
        #[arg(short, long)]
        why: Option<String>,
    },
    /// Pin a directory tree to a stable scope name (kept in your config, not in the project)
    Scope {
        #[command(subcommand)]
        cmd: ScopeCmd,
    },
    /// List secrets in the current scope (use / for the whole store)
    #[command(alias = "list")]
    Ls { path: Option<String> },
    /// Print a secret; walks up parent scopes to find it
    Show { name: String },
    /// Find secrets by name, keyword or description (never decrypts)
    #[command(alias = "search")]
    Find { pattern: String },
    /// Add a secret (stdin if piped, hidden prompt on a terminal)
    #[command(alias = "add")]
    Insert {
        name: String,
        #[arg(short, long)]
        multiline: bool,
        #[arg(short, long)]
        echo: bool,
        #[arg(short, long)]
        force: bool,
        /// Keywords for lookup, comma-separated or repeated
        #[arg(short, long)]
        keyword: Vec<String>,
        /// Plaintext description; never put secrets here
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Move the secrets of .env files into the vault (.env.<env> files go to that environment)
    Import {
        /// Files to import (default: .env)
        files: Vec<std::path::PathBuf>,
        /// Replace secrets that already exist
        #[arg(short, long)]
        force: bool,
        /// Only list what would be imported
        #[arg(long)]
        dry_run: bool,
    },
    /// Copy this scope's secrets to another service
    Push {
        #[command(subcommand)]
        cmd: PushCmd,
    },
    /// Ask the person at this machine for a secret in a dialog; the value goes straight to the vault
    Request {
        name: String,
        #[arg(short, long)]
        force: bool,
        #[arg(short, long)]
        keyword: Vec<String>,
        /// What it is for; shown in the dialog and kept as the description
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Find stored values in files, staged changes or agent transcripts (names and places only)
    Scan {
        /// Files or directories (default: here, unless --staged or --agents)
        paths: Vec<std::path::PathBuf>,
        /// What `git commit` would commit now (for a pre-commit hook)
        #[arg(long)]
        staged: bool,
        /// Claude Code and Codex transcripts in your home directory
        #[arg(long)]
        agents: bool,
    },
    /// Every change to a secret (commits, never values); --restore puts back an earlier value
    History {
        name: String,
        /// Put back the value from this commit (signed versions only)
        #[arg(long, value_name = "COMMIT")]
        restore: Option<String>,
    },
    /// What agents and containers asked for and changed (names, never values)
    Log {
        /// Lines per log
        #[arg(short = 'n', long, default_value_t = 40)]
        lines: usize,
    },
    /// Edit a secret in $EDITOR
    Edit { name: String },
    /// Generate a random secret
    Generate {
        name: String,
        length: Option<usize>,
        #[arg(short, long)]
        no_symbols: bool,
        /// Replace only the first line, keep the rest
        #[arg(short, long)]
        in_place: bool,
        #[arg(short, long)]
        force: bool,
        /// Do not print the value
        #[arg(short, long)]
        quiet: bool,
        #[arg(short, long)]
        keyword: Vec<String>,
        #[arg(short, long)]
        description: Option<String>,
    },
    /// Add keywords/description to a secret (metadata only, no decryption)
    Tag {
        name: String,
        keywords: Vec<String>,
        #[arg(short, long)]
        description: Option<String>,
        /// Remove the given keywords (and hosts) instead of adding
        #[arg(short, long)]
        remove: bool,
        /// Host this secret may be sent to; agents only ever get a placeholder, swapped for the value on
        /// requests to these hosts (repeatable)
        #[arg(long = "host")]
        hosts: Vec<String>,
        /// Host an agent's sandbox may also reach, such as a CDN the API's answers point to; no
        /// credential is sent there (repeatable, `pazz claude` only)
        #[arg(long = "reach")]
        reach: Vec<String>,
        /// Date the credential stops working (YYYY-MM-DD, or `none`); pazz warns two weeks ahead
        #[arg(long, value_name = "DATE")]
        expires: Option<String>,
        /// Record that the value leaked (where, when); cleared when you store a new value
        #[arg(long, value_name = "WHERE")]
        exposed: Option<String>,
    },
    /// Show a secret's path, keywords and description without revealing it
    Info { name: String },
    /// Remove a secret or directory
    #[command(alias = "remove", alias = "delete")]
    Rm {
        name: String,
        #[arg(short, long)]
        recursive: bool,
        #[arg(short, long)]
        force: bool,
    },
    /// Move or rename a secret or directory (metadata follows)
    #[command(alias = "rename")]
    Mv {
        from: String,
        to: String,
        /// Replace secrets that already exist at the destination
        #[arg(short, long)]
        force: bool,
    },
    /// Copy a secret or directory (metadata follows)
    #[command(alias = "copy")]
    Cp {
        from: String,
        to: String,
        #[arg(short, long)]
        force: bool,
    },
    /// Run git in the store
    Git {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Pull, verify and merge, then push the store; --all syncs every vault
    Sync {
        #[arg(long)]
        all: bool,
        /// When the same secret changed differently on two machines, keep this side's version
        #[arg(long, value_enum)]
        prefer: Option<Side>,
        /// Take the remote's changes to who can read or sign the vault, and its new key after `pazz
        /// vault upgrade`: shown and confirmed, or as they are at COMMIT, the remote commit you
        /// reviewed (`pazz git log -p @{u}`)
        #[arg(long, value_name = "COMMIT", num_args = 0..=1, default_missing_value = "", conflicts_with = "all")]
        trust: Option<String>,
        /// Run by autosync: never ask for anything; stop and log what needs a person
        #[arg(long, hide = true)]
        unattended: bool,
    },
    /// Keep every git vault synced in the background (launchd on macOS, a systemd timer on Linux,
    /// Task Scheduler on Windows)
    Autosync {
        #[command(subcommand)]
        cmd: AutosyncCmd,
    },
    /// Who can read and sign this vault: review and accept a change to it (default), compare it
    /// with another machine, check or re-sign every entry
    Trust {
        #[command(subcommand)]
        cmd: Option<TrustCmd>,
        /// Accept without asking (you have reviewed the changes)
        #[arg(short, long)]
        yes: bool,
    },
    /// PreToolUse hook: reads a tool call as JSON on stdin and blocks risky pazz usage
    Hook,
    /// Print instructions for coding agents; --write puts them in AGENTS.md and links CLAUDE.md to it
    AgentDocs {
        #[arg(long)]
        write: bool,
        /// Project directory (default: here)
        dir: Option<std::path::PathBuf>,
    },
    /// Serve an agent in another sandbox or OS account: release only the scopes of --dir directories
    Broker {
        /// The agent's account (name or uid); repeatable
        #[arg(long = "for", required = true)]
        users: Vec<String>,
        /// Directories (and everything below) whose scope secrets may be released; repeatable
        #[arg(long = "dir", required = true)]
        allow: Vec<std::path::PathBuf>,
        /// Ask on this terminal before releasing anything
        #[arg(long)]
        confirm: bool,
        /// Ask in a desktop dialog instead (for brokers started by `pazz claude --confirm`)
        #[arg(long, hide = true)]
        confirm_dialog: bool,
        /// Also serve these protected environments; requires --confirm, each release approved
        #[arg(long = "allow", value_name = "ENV")]
        allow_protected: Vec<String>,
        /// Also release scopes above the allowed directories (default: only the allowed trees)
        #[arg(long)]
        include_parents: bool,
        /// Environments the agent may request (default: shared values only); repeatable
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// Socket path (default /tmp/pazz-broker-UID/broker.sock)
        #[arg(long)]
        socket: Option<std::path::PathBuf>,
        /// Never release secrets tagged with --host, not even as placeholders (Claude Code's own proxy
        /// injects them in `pazz claude` sessions)
        #[arg(long)]
        no_hosted: bool,
        /// `pazz claude` session: the host-tagged entries Claude Code's proxy holds
        #[arg(long, hide = true, num_args = 0..)]
        held: Option<Vec<String>>,
        /// Agent session: answer only this process and its descendants; stop when it exits
        #[arg(long, hide = true)]
        session: Option<i32>,
        /// Lock the vault if the session ends without the launcher cleaning up
        #[arg(long, hide = true)]
        lock_on_exit: bool,
    },
    /// Start Claude Code sandboxed, with this directory's secrets available only through pazz
    Claude {
        /// Environments the agent may use besides the shared values (default: every unprotected one)
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// A protected environment (e.g. prod) for this session only, to run with and add new
        /// entries to, never change; you approve each use and new entry (implies --confirm)
        #[arg(long = "allow", value_name = "ENV")]
        allow_protected: Vec<String>,
        /// Approve each release of secrets in a dialog (once, or for the rest of the session)
        #[arg(long)]
        confirm: bool,
        /// Arguments passed to claude
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Start Codex sandboxed, with this directory's secrets available only through pazz
    Codex {
        /// Environments the agent may use besides the shared values (default: every unprotected one)
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// A protected environment (e.g. prod) for this session only, to run with and add new
        /// entries to, never change; you approve each use and new entry (implies --confirm)
        #[arg(long = "allow", value_name = "ENV")]
        allow_protected: Vec<String>,
        /// Approve each release of secrets in a dialog (once, or for the rest of the session)
        #[arg(long)]
        confirm: bool,
        /// Arguments passed to codex
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Serve this project's secrets to its dev container; the vault and key stay on this host
    Container {
        /// Container name or id (default: the dev container whose workspace is this directory)
        name: Option<String>,
        /// Environments the container may use besides the shared values (default: every unprotected one)
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// Wait for the container to start (up to 10 minutes)
        #[arg(long)]
        wait: bool,
        /// Keep serving in the background (for a dev container's initializeCommand)
        #[arg(long)]
        background: bool,
        /// Approve each release of secrets in a dialog (once, or while serving)
        #[arg(long)]
        confirm: bool,
        /// A protected environment for this container while served, each release approved
        #[arg(long = "allow", value_name = "ENV")]
        allow_protected: Vec<String>,
        #[arg(long, hide = true)]
        lock_on_exit: bool,
    },
    /// Deployed agents: machine keys that read one folder, served next to the agent or used in CI
    Deploy {
        #[command(subcommand)]
        cmd: DeployCmd,
    },
    /// Inside a container: pass requests to `pazz container` on the host
    #[command(hide = true)]
    Relay {
        #[arg(long)]
        socket: Option<std::path::PathBuf>,
    },
    /// Run a command with this scope's secrets as env vars; output is masked
    Run {
        #[arg(long)]
        no_mask: bool,
        /// Give the command only these secrets (name or variable, repeatable); a missing one is an error
        #[arg(long, value_name = "NAME")]
        only: Vec<String>,
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Print shell completions (bash, zsh, fish, …)
    Completions { shell: clap_complete::Shell },
    #[command(hide = true, name = "__agent")]
    AgentServe { ttl: u64, vault: String },
}

impl Cmd {
    /// The command's row in the policy table (`pazz_core::policy::COMMANDS`): the flag that
    /// changes who may use it, where one does.
    pub fn policy_name(&self) -> &'static str {
        match self {
            Cmd::Init { .. } => "init",
            Cmd::Unlock { .. } => "unlock",
            Cmd::Lock { .. } => "lock",
            Cmd::Status => "status",
            Cmd::Needs => "needs",
            Cmd::Set { value, force: true, .. } if crate::settings::looks_secret(value) => "set --force",
            Cmd::Set { .. } => "set",
            Cmd::Unset { .. } => "unset",
            Cmd::Settings => "settings",
            Cmd::Doctor => "doctor",
            Cmd::Vault { cmd } => match cmd {
                VaultCmd::Add { .. } => "vault add",
                VaultCmd::Pin { .. } => "vault pin",
                VaultCmd::Ls => "vault ls",
                VaultCmd::Rm { .. } => "vault rm",
                VaultCmd::Upgrade { .. } => "vault upgrade",
                VaultCmd::Passphrase { .. } => "vault passphrase",
            },
            Cmd::Bind { .. } => "bind",
            Cmd::Unbind { .. } => "unbind",
            Cmd::Which { .. } => "which",
            Cmd::Env { cmd } => match cmd {
                EnvCmd::Set { .. } => "env set",
                EnvCmd::Unset { .. } => "env unset",
                EnvCmd::Ls => "env ls",
                EnvCmd::Protect { .. } => "env protect",
                EnvCmd::Unprotect { .. } => "env unprotect",
            },
            Cmd::Allow { cmd } => match cmd {
                AllowCmd::Host { .. } => "allow host",
                AllowCmd::TlsCompat { .. } => "allow tls-compat",
                AllowCmd::LocalPorts { .. } => "allow local-ports",
                AllowCmd::Rm { .. } => "allow rm",
                AllowCmd::Ls => "allow ls",
            },
            Cmd::RequestAccess { .. } => "request-access",
            Cmd::Scope { cmd } => match cmd {
                ScopeCmd::Set { .. } => "scope set",
                ScopeCmd::Unset { .. } => "scope unset",
                ScopeCmd::Ls => "scope ls",
            },
            Cmd::Ls { .. } => "ls",
            Cmd::Show { .. } => "show",
            Cmd::Find { .. } => "find",
            Cmd::Insert { .. } => "insert",
            Cmd::Import { .. } => "import",
            Cmd::Push {
                cmd: PushCmd::Github { .. },
            } => "push github",
            Cmd::Request { .. } => "request",
            Cmd::Scan { .. } => "scan",
            Cmd::History { restore: Some(_), .. } => "history --restore",
            Cmd::History { .. } => "history",
            Cmd::Log { .. } => "log",
            Cmd::Edit { .. } => "edit",
            Cmd::Generate { in_place: true, .. } => "generate -i",
            Cmd::Generate { .. } => "generate",
            Cmd::Tag { hosts, .. } if !hosts.is_empty() => "tag --host",
            Cmd::Tag { reach, .. } if !reach.is_empty() => "tag --reach",
            Cmd::Tag { expires: Some(_), .. } => "tag --expires",
            Cmd::Tag { exposed: Some(_), .. } => "tag --exposed",
            Cmd::Tag { remove: true, .. } => "tag --remove",
            Cmd::Tag { .. } => "tag",
            Cmd::Info { .. } => "info",
            Cmd::Rm { recursive: true, .. } => "rm -r",
            Cmd::Rm { .. } => "rm",
            Cmd::Mv { .. } => "mv",
            Cmd::Cp { .. } => "cp",
            Cmd::Git { .. } => "git",
            Cmd::Sync { prefer: Some(_), .. } => "sync --prefer",
            Cmd::Sync { trust: Some(_), .. } => "sync --trust",
            Cmd::Sync { .. } => "sync",
            Cmd::Autosync { cmd } => match cmd {
                AutosyncCmd::On { .. } => "autosync on",
                AutosyncCmd::Off => "autosync off",
                AutosyncCmd::Status => "autosync status",
            },
            Cmd::Trust { cmd, .. } => match cmd {
                None => "trust",
                Some(TrustCmd::Fingerprint) => "trust fingerprint",
                Some(TrustCmd::Verify) => "trust verify",
                Some(TrustCmd::Resign { .. }) => "trust resign",
                Some(TrustCmd::Window { .. }) => "trust window",
            },
            Cmd::Hook => "hook",
            Cmd::AgentDocs { .. } => "agent-docs",
            Cmd::Broker { .. } => "broker",
            Cmd::Claude { .. } => "claude",
            Cmd::Codex { .. } => "codex",
            Cmd::Container { .. } => "container",
            Cmd::Deploy { cmd } => match cmd {
                DeployCmd::Add { .. } => "deploy add",
                DeployCmd::Ls => "deploy ls",
                DeployCmd::Rm { .. } => "deploy rm",
                DeployCmd::Serve {
                    allow_expired: true, ..
                } => "deploy serve --allow-expired",
                DeployCmd::Serve { .. } => "deploy serve",
                DeployCmd::Run { .. } => "deploy run",
            },
            Cmd::Relay { .. } => "relay",
            Cmd::Run { no_mask: true, .. } => "run --no-mask",
            Cmd::Run { .. } => "run",
            Cmd::Completions { .. } => "completions",
            Cmd::AgentServe { .. } => "__agent",
        }
    }
}

#[derive(Subcommand)]
pub enum TrustCmd {
    /// Who can read and sign this vault, as a code to compare with your other machines
    Fingerprint,
    /// Check that every entry is in the signed manifest and nothing is missing or altered
    Verify,
    /// Sign every entry as it is now, after reviewing what changed
    Resign {
        #[arg(short, long)]
        yes: bool,
    },
    /// Days each signed state of the vault stays valid (default 14): deployments won't start from an
    /// older one, and sync renews it at half. Without DAYS, prints it
    Window { days: Option<u32> },
}

#[derive(Subcommand)]
pub enum AutosyncCmd {
    /// Start: sync every git vault every N minutes
    On {
        #[arg(long, default_value_t = 15, value_name = "MINUTES")]
        every: u64,
    },
    /// Stop and remove the scheduled sync
    Off,
    /// Whether it's on, and its recent log
    Status,
}

#[derive(Subcommand)]
pub enum EnvCmd {
    /// Default environment for PATH (default: here) and everything below
    Set {
        env: String,
        path: Option<std::path::PathBuf>,
    },
    /// Remove the default environment for PATH (default: here)
    Unset { path: Option<std::path::PathBuf> },
    /// Defaults, protected environments, and environments present in this vault
    Ls,
    /// Agents may never use this environment
    Protect {
        env: String,
        /// For everyone who uses this vault: a signed change teammates review at their next sync
        #[arg(long)]
        team: bool,
    },
    /// Let agents use this environment again
    Unprotect {
        env: String,
        /// For everyone who uses this vault (the vault's own list)
        #[arg(long)]
        team: bool,
    },
}

#[derive(Subcommand)]
pub enum AllowCmd {
    /// Let sandboxed sessions reach HOST when host-tagged secrets limit the network
    Host {
        #[arg(required = true)]
        hosts: Vec<String>,
        /// Directory the grant covers, with everything below it (default: this project)
        #[arg(long)]
        path: Option<std::path::PathBuf>,
        #[command(flatten)]
        lifetime: Lifetime,
    },
    /// Use Claude Code's weaker network isolation, so Go programs such as `gh` can verify TLS (macOS)
    TlsCompat {
        #[arg(long)]
        path: Option<std::path::PathBuf>,
        #[command(flatten)]
        lifetime: Lifetime,
    },
    /// Let servers listen on local ports (a dev server). Commands can then also connect to any port on
    /// this machine, and other machines on the network to those servers
    LocalPorts {
        #[arg(long)]
        path: Option<std::path::PathBuf>,
        #[command(flatten)]
        lifetime: Lifetime,
    },
    /// Remove a grant: `rm host NAME`, `rm tls-compat` or `rm local-ports`
    Rm {
        kind: String,
        value: Option<String>,
        #[arg(long)]
        path: Option<std::path::PathBuf>,
    },
    /// All grants
    Ls,
}

#[derive(clap::Args)]
pub struct Lifetime {
    /// Days the grant lasts (default: 30)
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..), conflicts_with = "forever")]
    pub days: Option<u32>,
    /// Never expire
    #[arg(long)]
    pub forever: bool,
}

#[derive(Subcommand)]
pub enum ScopeCmd {
    /// Secrets made below PATH (default: here) use scope NAME instead of their path under $HOME
    Set {
        name: String,
        path: Option<std::path::PathBuf>,
    },
    /// Remove the scope name for PATH (default: here)
    Unset { path: Option<std::path::PathBuf> },
    /// Scope names and the directories they apply to
    Ls,
}

#[derive(clap::ValueEnum, Clone, Copy, PartialEq)]
pub enum Side {
    Local,
    Remote,
}

#[derive(Subcommand)]
pub enum DeployCmd {
    /// Create a deployment: a machine key that can read one folder; prints its token once
    Add {
        name: String,
        /// The folder it may read (relative to this directory's scope, or /absolute), e.g. @prod
        #[arg(long)]
        path: String,
        /// Write the token to this new file instead of printing it
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// The token stops working after this many days (default 90; 0 for never)
        #[arg(long, default_value_t = 90)]
        days: u32,
    },
    /// List deployments and the folders they can read
    Ls,
    /// Revoke a deployment: remove its key and re-encrypt what it could read
    Rm { name: String },
    /// In the deployment: serve the folder to an agent on a socket (token in PAZZ_DEPLOY or PAZZ_DEPLOY_FILE)
    Serve {
        #[arg(long, default_value = "/run/pazz/broker.sock")]
        socket: std::path::PathBuf,
        /// Only answer these users or uids, e.g. the agent container's (default: the sidecar's own uid)
        #[arg(long = "for")]
        users: Vec<String>,
        /// Pull the vault repo this often (`90s`, `5m`; a bare number is minutes) and serve the new
        /// state once it verifies, so rotated secrets reach a running deployment. The checkout must
        /// be a git clone the sidecar can write
        #[arg(long, value_name = "INTERVAL", value_parser = parse_interval)]
        refresh: Option<std::time::Duration>,
        /// Emergency only, by a person: start even though the vault's signed state has expired
        /// (logged). A newer state fetched later must still be unexpired
        #[arg(long)]
        allow_expired: bool,
    },
    /// In the deployment: run a command with the folder's secrets, e.g. a CI step
    Run {
        #[arg(trailing_var_arg = true, required = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

#[derive(Subcommand)]
pub enum PushCmd {
    /// Set them as GitHub Actions secrets through `gh`, for CI (human only: never from an agent session)
    Github {
        /// Push only these secrets (name or variable, repeatable); default is every secret in this scope
        names: Vec<String>,
        /// OWNER/REPO (default: the repository of this directory)
        #[arg(long)]
        repo: Option<String>,
        /// A GitHub environment (e.g. production) instead of the whole repository
        #[arg(long = "github-env", value_name = "ENV")]
        github_env: Option<String>,
        /// Only list what would be set
        #[arg(long)]
        dry_run: bool,
        /// Don't ask first
        #[arg(short, long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
pub enum VaultCmd {
    /// Register a vault: a git vault (then `pazz init --vault NAME`), or one in another store with --backend
    Add {
        name: String,
        /// Store location (default ~/.pazz-stores/NAME)
        #[arg(long, conflicts_with = "backend")]
        path: Option<String>,
        /// Keep values in another store: `vault` (HashiCorp Vault or OpenBao, built in) or a helper
        /// program speaking pazz's backend protocol (see docs/backends.md)
        #[arg(long)]
        backend: Option<String>,
        /// Argument for the backend, repeatable: `addr=https://…`, `mount=secret`, `prefix=team`, `namespace=…`, `cacert=FILE` for
        /// `vault`; passed as is to a helper
        #[arg(long = "backend-arg", requires = "backend")]
        backend_args: Vec<String>,
        /// Variable a backend helper may read beyond the base list and what it declares, repeatable
        /// (`NAME_*` for a prefix)
        #[arg(long = "pass-env", requires = "backend")]
        pass_env: Vec<String>,
    },
    /// Trust a vault's backend helper as it is now, after you have reviewed a change to it
    Pin {
        name: String,
        /// Variable the helper may read beyond the base list and what it declares, repeatable
        /// (`NAME_*` for a prefix)
        #[arg(long = "pass-env")]
        pass_env: Vec<String>,
    },
    /// Vaults and where they are stored
    Ls,
    /// Forget a vault (its repo and identity files are left in place)
    Rm { name: String },
    /// Bring a git vault to the current format (format 3: post-quantum keys), re-encrypting every
    /// entry and replacing every deployment key
    Upgrade {
        /// The vault (default: this directory's)
        name: Option<String>,
        /// Directory for the deployments' new tokens, one NAME.token each (printed only to a terminal otherwise)
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// The new tokens stop working after this many days (default 90; 0 for never)
        #[arg(long, default_value_t = 90)]
        days: u32,
        /// Upgrade without asking
        #[arg(short, long)]
        yes: bool,
    },
    /// Change a git vault's passphrase (the key stays the same, so nothing is re-encrypted)
    Passphrase {
        /// The vault (default: this directory's)
        name: Option<String>,
    },
}

fn parse_interval(s: &str) -> Result<std::time::Duration, String> {
    let (n, unit) = match s.strip_suffix('s') {
        Some(n) => (n, 1),
        None => (s.strip_suffix('m').unwrap_or(s), 60),
    };
    match n.parse::<u64>() {
        Ok(n) if n > 0 => Ok(std::time::Duration::from_secs(n * unit)),
        _ => Err(format!("{s:?} is not an interval such as 90s or 5m")),
    }
}
