use std::path::PathBuf;

use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::output::{ColorMode, OutputFormat};

/// A native command-line manager for Mihomo.
#[derive(Parser)]
#[command(name = "hsalc", version, propagate_version = true)]
#[command(about = "A native command-line manager for Mihomo")]
#[command(
    long_about = "A native command-line manager for Mihomo.\n\nRun `hsalc setup` for a managed local installation. Use --controller or HSALC_CONTROLLER to operate an independently managed Mihomo process."
)]
pub struct Cli {
    /// Directory for managed configuration, cores, state, profiles, and logs.
    #[arg(long, global = true, env = "HSALC_HOME")]
    pub home: Option<PathBuf>,

    /// Mihomo external-controller URL.
    #[arg(
        long,
        short = 'c',
        global = true,
        env = "HSALC_CONTROLLER",
        default_value = "http://127.0.0.1:9090"
    )]
    pub controller: String,

    /// Bearer secret configured by Mihomo.
    #[arg(
        long,
        short = 's',
        global = true,
        env = "HSALC_SECRET",
        hide_env_values = true
    )]
    pub secret: Option<String>,

    /// Read the Bearer secret from a file (a trailing newline is ignored).
    #[arg(
        long,
        global = true,
        env = "HSALC_SECRET_FILE",
        conflicts_with = "secret"
    )]
    pub secret_file: Option<PathBuf>,

    /// Connect through a Unix-domain controller socket instead of TCP.
    #[cfg(unix)]
    #[arg(long, global = true, env = "HSALC_SOCKET")]
    pub unix_socket: Option<PathBuf>,

    /// Per-request timeout in seconds (streaming commands are not timed out).
    #[arg(long, global = true, env = "HSALC_TIMEOUT", default_value_t = 10, value_parser = clap::value_parser!(u64).range(1..))]
    pub request_timeout: u64,

    /// TCP/TLS connection timeout in seconds.
    #[arg(long, global = true, default_value_t = 5, value_parser = clap::value_parser!(u64).range(1..))]
    pub connect_timeout: u64,

    /// Accept invalid TLS certificates.
    #[arg(long, short = 'k', global = true)]
    pub insecure: bool,

    /// Output format. Streams use NDJSON in json mode.
    #[arg(
        long,
        short = 'o',
        global = true,
        env = "HSALC_OUTPUT",
        default_value = "table"
    )]
    pub output: OutputFormat,

    /// Color output: auto detects terminals and respects `NO_COLOR`.
    #[arg(long, global = true, env = "HSALC_COLOR", default_value = "auto")]
    pub color: ColorMode,

    /// Suppress successful mutation messages.
    #[arg(long, short = 'q', global = true)]
    pub quiet: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(hide = true)]
    PrivilegedRun { identity: String },
    #[command(hide = true)]
    PrivilegedStop {
        identity: String,
        pid: u32,
        signal: String,
    },
    /// Install and configure a managed Mihomo instance.
    Setup(SetupArgs),
    /// Install, run, supervise, and inspect the managed Mihomo core.
    Core(CoreArgs),
    /// Install and control the current-user background service.
    Service(ServiceArgs),
    /// Enable or disable automatic background startup.
    Autostart(AutostartArgs),
    /// Configure TUN, operating-system proxy settings, and shell proxy variables.
    Network(NetworkArgs),
    /// Generate a shell completion script.
    Completions(CompletionsArgs),
    /// Show core, mode, TUN, traffic totals, and current selections.
    Status,
    /// Show the Mihomo core version.
    Version,
    /// Inspect or switch policy groups and proxies.
    #[command(alias = "proxies")]
    Proxy(ProxyArgs),
    /// Inspect and test policy groups.
    #[command(alias = "groups")]
    Group(GroupArgs),
    /// Manage proxy and rule providers.
    #[command(alias = "providers")]
    Provider(ProviderArgs),
    /// Inspect and temporarily enable or disable routing rules.
    #[command(alias = "rules")]
    Rule(RuleArgs),
    /// Inspect and close active connections.
    #[command(alias = "connections")]
    Connection(ConnectionArgs),
    /// Stream core logs.
    Logs(LogsArgs),
    /// Stream traffic rates and totals.
    Traffic(StreamArgs),
    /// Stream memory usage.
    Memory(StreamArgs),
    /// Inspect, patch, or reload the running configuration.
    #[command(alias = "settings")]
    Config(ConfigArgs),
    /// Add, inspect, activate, update, and remove local profiles.
    #[command(alias = "profiles")]
    Profile(ProfileArgs),
    /// Query the Mihomo DNS resolver.
    Dns(DnsArgs),
    /// Flush runtime caches.
    Cache(CacheArgs),
    /// Restart the Mihomo core.
    Restart(RestartArgs),
    /// Update the core or GEO databases.
    #[command(alias = "upgrade")]
    Update(UpdateArgs),
    /// Read, write, or delete controller storage values.
    Storage(StorageArgs),
    /// Run diagnostic controller operations.
    Debug(DebugArgs),
    /// Send an arbitrary request for forward-compatible API access.
    Api(ApiArgs),
}

#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct SetupArgs {
    #[command(subcommand)]
    pub command: Option<SetupCommand>,
    /// Configuration source: a local YAML file, `-`, or an HTTP(S) URL.
    pub source: Option<String>,
    /// Name for the managed profile created from SOURCE.
    #[arg(long, short = 'n')]
    pub name: Option<String>,
    #[command(flatten)]
    pub core: CoreInstallArgs,
    /// Accept an invalid certificate when downloading the configuration.
    #[arg(long)]
    pub allow_invalid_cert: bool,
    /// Do not install automatic startup for the current user.
    #[arg(long)]
    pub no_autostart: bool,
    /// Prepare everything without starting Mihomo.
    #[arg(long, conflicts_with = "system_proxy")]
    pub no_start: bool,
    /// Enable the operating-system proxy after Mihomo becomes healthy.
    #[arg(long)]
    pub system_proxy: bool,
}

#[derive(Debug, Subcommand)]
pub enum SetupCommand {
    /// Stop managed processes and remove the service, configuration, cores, and state.
    Deinit(DeinitArgs),
}

#[derive(Debug, Args)]
pub struct DeinitArgs {
    /// Confirm removal without an interactive prompt.
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct CoreArgs {
    #[command(subcommand)]
    pub command: CoreCommand,
}

#[derive(Debug, Subcommand)]
pub enum CoreCommand {
    /// Show installed, supervisor, and background-service state.
    #[command(alias = "status")]
    Info,
    /// Download, verify, and select a Mihomo binary.
    Install(CoreInstallArgs),
    /// Download, verify, and select a newer Mihomo binary.
    Update(CoreInstallArgs),
    /// Verify the selected binary and report its version.
    Verify,
    /// Show the selected release and executable version.
    Version,
    /// Print the selected binary path.
    Path,
    /// Remove all installed managed binaries while stopped.
    Remove {
        /// Confirm removal of every installed managed binary.
        #[arg(long)]
        all: bool,
    },
    /// Start the supervisor in the background.
    Start(CoreStartArgs),
    /// Run the supervisor in the foreground.
    Run,
    /// Stop the supervisor and Mihomo.
    Stop(CoreStopArgs),
    /// Restart the supervisor and Mihomo.
    Restart(CoreStopArgs),
    /// Read the managed Mihomo log.
    Logs(CoreLogsArgs),
    /// Check paths, binary integrity, configuration, and supervisor state.
    Doctor,
}

#[derive(Debug, Args, Clone)]
pub struct CoreInstallArgs {
    /// Release channel.
    #[arg(long, value_enum, default_value = "stable")]
    pub channel: CoreChannel,
    /// Exact stable release tag, such as v1.19.28.
    #[arg(id = "core_version", long = "core-version", conflicts_with = "from")]
    pub version: Option<String>,
    /// Import an existing uncompressed Mihomo executable instead of downloading.
    #[arg(long, value_name = "PATH", conflicts_with = "core_version")]
    pub from: Option<PathBuf>,
    /// Reinstall even when the selected artifact is already current.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CoreChannel {
    Stable,
    Alpha,
}

#[derive(Debug, Args)]
pub struct CoreStartArgs {
    /// Run in the foreground instead of detaching.
    #[arg(long)]
    pub foreground: bool,
    /// Seconds to wait for the supervisor to start.
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..))]
    pub wait: u64,
}

#[derive(Debug, Args, Clone, Copy)]
pub struct CoreStopArgs {
    /// Seconds to wait for a graceful stop.
    #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u64).range(1..))]
    pub timeout: u64,
}

#[derive(Debug, Args)]
pub struct CoreLogsArgs {
    /// Continue printing appended log data.
    #[arg(long, short = 'f')]
    pub follow: bool,
    /// Print at most this many trailing lines before following.
    #[arg(long, short = 'n', default_value_t = 200)]
    pub lines: usize,
}

#[derive(Debug, Args)]
pub struct ServiceArgs {
    #[command(subcommand)]
    pub command: ServiceCommand,
}

#[derive(Debug, Subcommand)]
pub enum ServiceCommand {
    /// Install the current-user background service without enabling automatic startup.
    Install {
        /// Install it without starting it immediately.
        #[arg(long)]
        no_start: bool,
    },
    /// Stop and remove the background service and its automatic-start definition.
    Uninstall,
    /// Start the installed background service.
    Start,
    /// Stop the installed background service.
    Stop,
    /// Restart the installed background service.
    Restart,
    /// Show installation and supervisor state.
    Status,
}

#[derive(Debug, Args)]
pub struct AutostartArgs {
    #[command(subcommand)]
    pub command: AutostartCommand,
}

#[derive(Debug, Subcommand)]
pub enum AutostartCommand {
    /// Enable automatic startup for an installed service.
    Enable,
    /// Disable automatic startup without stopping or uninstalling the service.
    Disable,
    /// Show whether automatic startup is enabled.
    Status,
}

#[derive(Debug, Args)]
pub struct NetworkArgs {
    #[command(subcommand)]
    pub command: NetworkCommand,
}

#[derive(Debug, Subcommand)]
pub enum NetworkCommand {
    /// Inspect or configure Mihomo TUN mode.
    Tun(TunArgs),
    /// Manage desktop operating-system proxy settings.
    SystemProxy(SystemProxyArgs),
    /// Print proxy environment-variable commands for a shell.
    ProxyEnv(ProxyEnvArgs),
}

#[derive(Debug, Args)]
pub struct SystemProxyArgs {
    #[command(subcommand)]
    pub command: SystemProxyCommand,
}

#[derive(Debug, Subcommand)]
pub enum SystemProxyCommand {
    /// Show backend availability, ownership, and current proxy settings.
    Status,
    /// Point the operating-system proxy at the healthy Mihomo mixed listener.
    Enable {
        /// Proxy host written to the operating-system settings.
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Override the mixed listener port discovered from Mihomo.
        #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
        port: Option<u16>,
        /// Comma-separated bypass entries; repeat to add entries.
        #[arg(long, value_delimiter = ',')]
        bypass: Vec<String>,
        /// Replace proxy settings that changed outside hsalc.
        #[arg(long)]
        force: bool,
    },
    /// Restore the proxy settings captured by hsalc.
    Disable {
        /// Restore the captured settings even if the current values changed externally.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Debug, Args)]
pub struct ProxyEnvArgs {
    /// Shell syntax to generate; inferred from the environment when omitted.
    #[arg(long, value_enum)]
    pub shell: Option<ProxyEnvShell>,
    /// Print commands that remove proxy variables instead of setting them.
    #[arg(long)]
    pub unset: bool,
    /// Proxy host used in generated URLs.
    #[arg(long, default_value = "127.0.0.1")]
    pub host: String,
    /// Override the HTTP listener port discovered from Mihomo.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub http_port: Option<u16>,
    /// Override the SOCKS listener port discovered from Mihomo.
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub socks_port: Option<u16>,
    /// Comma-separated no-proxy entries; repeat to add entries.
    #[arg(long, value_delimiter = ',')]
    pub bypass: Vec<String>,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum ProxyEnvShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Cmd,
    Nushell,
}

#[derive(Clone, Copy, Debug, Args)]
pub struct CompletionsArgs {
    /// Shell whose completion script should be generated.
    #[arg(value_enum)]
    pub shell: CompletionShell,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

#[derive(Debug, Args)]
pub struct ProxyArgs {
    #[command(subcommand)]
    pub command: ProxyCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProxyCommand {
    /// List all proxies and policy groups.
    List(FilterArgs),
    /// Show one proxy or policy group.
    #[command(alias = "show")]
    Get { name: String },
    /// Select a node in a Selector policy group.
    Select { group: String, node: String },
    /// Clear the pinned choice of an automatic policy group.
    #[command(alias = "unfix")]
    Unselect { group: String },
    /// Measure one proxy's latency.
    Delay(DelayArgs),
}

#[derive(Debug, Args)]
pub struct GroupArgs {
    #[command(subcommand)]
    pub command: GroupCommand,
}

#[derive(Debug, Subcommand)]
pub enum GroupCommand {
    /// List policy groups.
    List(FilterArgs),
    /// Show one policy group.
    #[command(alias = "show")]
    Get { name: String },
    /// Measure every member in a policy group.
    Delay(GroupDelayArgs),
}

#[derive(Debug, Args, Default)]
pub struct FilterArgs {
    /// Keep rows containing this text (case-insensitive).
    #[arg(long, short = 'm')]
    pub r#match: Option<String>,
}

#[derive(Debug, Args)]
pub struct DelayArgs {
    /// Proxy or node name.
    pub name: String,
    /// Test URL.
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub url: String,
    /// Timeout in milliseconds.
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u32).range(1..))]
    pub timeout: u32,
    /// Expected HTTP status expression, such as 204 or 200-299.
    #[arg(long)]
    pub expected: Option<String>,
}

#[derive(Debug, Args)]
pub struct GroupDelayArgs {
    /// Policy group name.
    pub name: String,
    /// Test URL.
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub url: String,
    /// Timeout in milliseconds.
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u32).range(1..))]
    pub timeout: u32,
    /// Expected HTTP status expression, such as 204 or 200-299.
    #[arg(long)]
    pub expected: Option<String>,
}

#[derive(Debug, Args)]
pub struct ProviderArgs {
    #[command(subcommand)]
    pub command: ProviderCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProviderCommand {
    /// Manage proxy providers.
    #[command(alias = "proxies")]
    Proxy(ProxyProviderArgs),
    /// Manage rule providers.
    #[command(alias = "rules")]
    Rule(RuleProviderArgs),
}

#[derive(Debug, Args)]
pub struct ProxyProviderArgs {
    #[command(subcommand)]
    pub command: ProxyProviderCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProxyProviderCommand {
    /// List all proxy providers.
    List(FilterArgs),
    /// Show one proxy provider.
    #[command(alias = "show")]
    Get { provider: String },
    /// Update a proxy provider from its source.
    Update { provider: String },
    /// Run a provider-wide health check.
    Healthcheck { provider: String },
    /// Show a node inside a provider.
    Node { provider: String, node: String },
    /// Measure a node inside a provider.
    Delay(ProviderDelayArgs),
}

#[derive(Debug, Args)]
pub struct ProviderDelayArgs {
    pub provider: String,
    pub node: String,
    #[arg(long, default_value = "https://www.gstatic.com/generate_204")]
    pub url: String,
    #[arg(long, default_value_t = 5000, value_parser = clap::value_parser!(u32).range(1..))]
    pub timeout: u32,
    #[arg(long)]
    pub expected: Option<String>,
}

#[derive(Debug, Args)]
pub struct RuleProviderArgs {
    #[command(subcommand)]
    pub command: RuleProviderCommand,
}

#[derive(Debug, Subcommand)]
pub enum RuleProviderCommand {
    /// List all rule providers.
    List(FilterArgs),
    /// Update a rule provider from its source.
    Update { provider: String },
}

#[derive(Debug, Args)]
pub struct RuleArgs {
    #[command(subcommand)]
    pub command: RuleCommand,
}

#[derive(Debug, Subcommand)]
pub enum RuleCommand {
    /// List routing rules.
    List(RuleListArgs),
    /// Temporarily disable rules by zero-based index.
    Disable {
        #[arg(required = true)]
        indices: Vec<u32>,
    },
    /// Re-enable rules by zero-based index.
    Enable {
        #[arg(required = true)]
        indices: Vec<u32>,
    },
}

#[derive(Debug, Args, Default)]
pub struct RuleListArgs {
    /// Keep rows containing this text (case-insensitive).
    #[arg(long, short = 'm')]
    pub r#match: Option<String>,
    /// Only show rules targeting this proxy/group.
    #[arg(long)]
    pub proxy: Option<String>,
    /// Only show this rule type.
    #[arg(long, name = "TYPE")]
    pub r#type: Option<String>,
}

#[derive(Debug, Args)]
pub struct ConnectionArgs {
    #[command(subcommand)]
    pub command: ConnectionCommand,
}

#[derive(Debug, Subcommand)]
pub enum ConnectionCommand {
    /// List the current active connections.
    List(ConnectionListArgs),
    /// Stream connection snapshots.
    Watch(ConnectionWatchArgs),
    /// Close one connection by ID.
    Close { id: String },
    /// Close every active connection.
    CloseAll,
}

#[derive(Debug, Args, Default)]
pub struct ConnectionListArgs {
    /// Keep rows containing this text (case-insensitive).
    #[arg(long, short = 'm')]
    pub r#match: Option<String>,
}

#[derive(Debug, Args)]
pub struct ConnectionWatchArgs {
    /// Snapshot interval in milliseconds.
    #[arg(long, default_value_t = 1000, value_parser = clap::value_parser!(u32).range(100..))]
    pub interval: u32,
    /// Stop after this many snapshots; zero follows until interrupted.
    #[arg(long, short = 'n', default_value_t = 0)]
    pub count: usize,
    /// Keep rows containing this text (case-insensitive).
    #[arg(long, short = 'm')]
    pub r#match: Option<String>,
}

#[derive(Debug, Args)]
pub struct LogsArgs {
    /// Minimum log level.
    #[arg(long, default_value = "info")]
    pub level: LogLevel,
    /// Request structured logs with time and fields.
    #[arg(long)]
    pub structured: bool,
    /// Stop after this many messages; zero follows until interrupted.
    #[arg(long, short = 'n', default_value_t = 0)]
    pub count: usize,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum LogLevel {
    Debug,
    Info,
    Warning,
    Error,
}

impl LogLevel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, Args)]
pub struct StreamArgs {
    /// Stop after this many samples; zero follows until interrupted.
    #[arg(long, short = 'n', default_value_t = 0)]
    pub count: usize,
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigCommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Show the complete running configuration.
    Show,
    /// Merge a JSON/YAML object into the running configuration.
    Patch(ConfigPatchArgs),
    /// Reload a configuration file or inline payload.
    Reload(ConfigReloadArgs),
    /// Get or set routing mode.
    Mode(ModeArgs),
    /// Refresh the GEO database using the running configuration.
    GeoUpdate(BodyArgs),
}

#[derive(Debug, Args)]
pub struct ProfileArgs {
    /// Override the local profile directory.
    #[arg(long, env = "HSALC_HOME", global = true)]
    pub data_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub command: ProfileCommand,
}

#[derive(Debug, Subcommand)]
pub enum ProfileCommand {
    /// List locally managed profiles.
    List,
    /// Add a local file, stdin (`-`), or HTTP(S) subscription.
    #[command(alias = "import")]
    Add {
        source: String,
        /// Profile display name; inferred from the source when omitted.
        #[arg(long, short = 'n')]
        name: Option<String>,
        /// Replace an existing profile with the same name.
        #[arg(long)]
        force: bool,
        /// Activate the profile after adding it.
        #[arg(long)]
        activate: bool,
        /// Accept an invalid certificate when downloading this profile.
        #[arg(long)]
        allow_invalid_cert: bool,
    },
    /// Show profile metadata.
    #[command(alias = "show")]
    Get { name: String },
    /// Reload the core using a locally managed profile.
    #[command(alias = "use")]
    Activate {
        name: String,
        /// Force the controller reload operation.
        #[arg(long)]
        force: bool,
    },
    /// Refresh one profile from its original source.
    Update {
        name: String,
        /// Accept an invalid certificate for this refresh.
        #[arg(long)]
        allow_invalid_cert: bool,
        /// Force controller reload if this profile is active.
        #[arg(long)]
        force: bool,
    },
    /// Refresh all profiles that have reusable sources.
    UpdateAll {
        /// Accept invalid certificates for remote sources.
        #[arg(long)]
        allow_invalid_cert: bool,
        /// Force controller reload of the active profile.
        #[arg(long)]
        force: bool,
    },
    /// Remove a locally managed profile.
    #[command(alias = "delete")]
    Remove {
        name: String,
        /// Permit removal of the active profile.
        #[arg(long)]
        force: bool,
    },
    /// Rename a profile.
    Rename { name: String, new_name: String },
    /// Print a profile's YAML document.
    Cat { name: String },
    /// Copy a profile document to a file (`-` writes stdout).
    Export { name: String, destination: PathBuf },
}

#[derive(Debug, Args)]
#[command(group(clap::ArgGroup::new("patch-source").required(true).multiple(false).args(["data", "file", "set"])))]
pub struct ConfigPatchArgs {
    /// JSON/YAML object, or @PATH / @- to read a file/stdin.
    #[arg(long, short = 'd')]
    pub data: Option<String>,
    /// JSON/YAML file (`-` reads stdin).
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,
    /// Dotted KEY=VALUE assignment; repeat for multiple values.
    #[arg(long, value_name = "KEY=VALUE", num_args = 1..)]
    pub set: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ConfigReloadArgs {
    /// Configuration file path as seen by the Mihomo process.
    #[arg(long, default_value = "")]
    pub path: String,
    /// Inline YAML configuration payload.
    #[arg(long, default_value = "")]
    pub payload: String,
    /// Force reload even when validation reports incompatible changes.
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct ModeArgs {
    #[command(subcommand)]
    pub command: ModeCommand,
}

#[derive(Debug, Subcommand)]
pub enum ModeCommand {
    /// Show the current routing mode.
    Get,
    /// Set rule, global, or direct mode.
    Set { mode: ClashMode },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ClashMode {
    Rule,
    Global,
    Direct,
}

impl ClashMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rule => "rule",
            Self::Global => "global",
            Self::Direct => "direct",
        }
    }
}

#[derive(Debug, Args)]
pub struct TunArgs {
    #[command(subcommand)]
    pub command: TunCommand,
}

#[derive(Debug, Subcommand)]
pub enum TunCommand {
    /// Show the running TUN configuration.
    Status,
    /// Prepare the selected managed core for TUN operation.
    Prepare,
    /// Enable TUN mode, optionally choosing a stack.
    Enable {
        #[arg(long)]
        stack: Option<TunStack>,
    },
    /// Disable TUN mode.
    Disable,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum TunStack {
    Mixed,
    Gvisor,
    System,
}

impl TunStack {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mixed => "mixed",
            Self::Gvisor => "gvisor",
            Self::System => "system",
        }
    }
}

#[derive(Debug, Args)]
pub struct DnsArgs {
    #[command(subcommand)]
    pub command: DnsCommand,
}

#[derive(Debug, Subcommand)]
pub enum DnsCommand {
    /// Resolve a domain through Mihomo's internal DNS resolver.
    Query {
        name: String,
        /// DNS record type (A, AAAA, MX, TXT, and so on).
        #[arg(long, short = 't', default_value = "A")]
        r#type: String,
    },
}

#[derive(Debug, Args)]
pub struct CacheArgs {
    #[command(subcommand)]
    pub command: CacheCommand,
}

#[derive(Debug, Subcommand)]
pub enum CacheCommand {
    /// Flush one or all runtime caches.
    Flush {
        #[arg(value_enum, default_value = "all")]
        target: CacheTarget,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CacheTarget {
    Dns,
    Fakeip,
    All,
}

#[derive(Debug, Args, Default)]
pub struct BodyArgs {
    /// File path as seen by the Mihomo process.
    #[arg(long, default_value = "")]
    pub path: String,
    /// Inline payload.
    #[arg(long, default_value = "")]
    pub payload: String,
}

#[derive(Debug, Args, Default)]
pub struct RestartArgs {
    /// Configuration file path as seen by the Mihomo process.
    #[arg(long, default_value = "")]
    pub path: String,
    /// Inline configuration payload.
    #[arg(long, default_value = "")]
    pub payload: String,
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    #[command(subcommand)]
    pub command: UpdateCommand,
}

#[derive(Debug, Subcommand)]
pub enum UpdateCommand {
    /// Update the Mihomo core.
    Core {
        #[arg(long, default_value = "auto")]
        channel: UpdateChannel,
        #[arg(long)]
        force: bool,
        #[command(flatten)]
        body: BodyArgs,
    },
    /// Update GEO databases.
    Geo(BodyArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum UpdateChannel {
    Release,
    Alpha,
    Auto,
}

impl UpdateChannel {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Release => "release",
            Self::Alpha => "alpha",
            Self::Auto => "auto",
        }
    }
}

#[derive(Debug, Args)]
pub struct StorageArgs {
    #[command(subcommand)]
    pub command: StorageCommand,
}

#[derive(Debug, Subcommand)]
pub enum StorageCommand {
    /// Read a stored JSON value.
    Get { key: String },
    /// Store a JSON/YAML value (limited to 1 MiB by Mihomo).
    Set {
        key: String,
        /// Value, or @PATH / @- to read a file/stdin.
        value: String,
    },
    /// Delete a stored value.
    Delete { key: String },
}

#[derive(Debug, Args)]
pub struct DebugArgs {
    #[command(subcommand)]
    pub command: DebugCommand,
}

#[derive(Debug, Subcommand)]
pub enum DebugCommand {
    /// Ask the core to perform garbage collection (requires debug log level).
    Gc,
    /// Download a pprof report (requires debug log level).
    Pprof {
        /// Report name, such as heap, allocs, goroutine, or profile.
        #[arg(default_value = "heap")]
        report: String,
        /// Request the raw profile representation when supported.
        #[arg(long)]
        raw: bool,
        /// Write bytes to this file instead of stdout.
        #[arg(long, short = 'f')]
        file: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct ApiArgs {
    /// HTTP method.
    pub method: HttpMethod,
    /// Controller path, for example /version.
    pub path: String,
    /// Query pair in KEY=VALUE form; repeat as needed.
    #[arg(long, short = 'Q', value_name = "KEY=VALUE")]
    pub query: Vec<String>,
    /// JSON/YAML body, or @PATH / @- to read a file/stdin.
    #[arg(long, short = 'd')]
    pub data: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl From<HttpMethod> for reqwest::Method {
    fn from(value: HttpMethod) -> Self {
        match value {
            HttpMethod::Get => Self::GET,
            HttpMethod::Post => Self::POST,
            HttpMethod::Put => Self::PUT,
            HttpMethod::Patch => Self::PATCH,
            HttpMethod::Delete => Self::DELETE,
        }
    }
}
