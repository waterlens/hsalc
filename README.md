# hsalc

**A native command-line manager for [Mihomo](https://github.com/MetaCubeX/mihomo).**

## Installation

Download and verify the latest release on Linux or macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/waterlens/hsalc/main/scripts/install.sh | bash
```

The installer writes the executable to `~/.local/bin` and installs completion
for the shell named by `$SHELL`. Override the destination with
`HSALC_INSTALL_DIR`; use `--completions all`, `--completions SHELL`, or
`--no-completions` to control completion files. Run `scripts/install.sh help`
for version selection, local-file installation, update checks, and removal. It
never installs a service or removes managed configuration and state. Run
`hsalc setup deinit` before uninstalling the executable when a complete cleanup
is intended.

Install the published crate with Rust 1.96 or newer:

```sh
cargo install hsalc --locked
```

To build from a checkout:

```sh
cargo install --locked --path .
```

Run the development checks with:

```sh
cargo test --locked
cargo clippy --all-targets -- -D warnings
```

## First setup

For a local managed installation, start with:

```sh
hsalc setup [SOURCE]
```

`SOURCE` may be a local YAML file, `-` for standard input, or an HTTP(S) profile
URL. Setup performs the complete current-user installation:

1. Initializes the protected hsalc home directory and controller secret.
2. Downloads and verifies the latest stable Mihomo release, or imports the
   executable supplied with `--from`.
3. Imports and activates `SOURCE` when one is supplied. Without a source, hsalc
   creates a minimal direct-only configuration.
4. Materializes the effective configuration, which Mihomo validates before it
   is launched.
5. Installs current-user automatic startup unless `--no-autostart` is used.
6. Starts the supervised core unless `--no-start` is used.
7. Enables the operating-system proxy when `--system-proxy` is requested.

Examples:

```sh
# Latest stable core with the built-in direct-only starting configuration
hsalc setup

# Set up Mihomo and point desktop proxy settings at its mixed listener
hsalc setup --system-proxy

# Install, name, activate, and start a local profile
hsalc setup ./home.yaml --name home

# Install a subscription profile
hsalc setup 'https://profiles.example/subscription.yaml' --name travel

# Read a named profile from standard input
curl -fsS https://example.com/profile.yaml | hsalc setup - --name piped

# Select the official alpha channel
hsalc setup ./home.yaml --channel alpha

# Use an already downloaded, uncompressed Mihomo executable
hsalc setup ./home.yaml --from ./mihomo

# Prepare files without installing startup or launching the core
hsalc setup ./home.yaml --no-autostart --no-start
```

After setup:

```sh
hsalc core info
hsalc status
hsalc proxy list
```

`core info` reports the local installation, supervisor, selected configuration,
and background-startup state. The root `status` command queries the running
controller for its mode, ports, traffic totals, rules, connections, and policy
selections.

Interactive lifecycle commands report each long-running step on standard error,
including the equivalent direct subcommand, elapsed time, and completion state.
This keeps standard output available for structured results and redirection.

## Core lifecycle

### Verified installation and updates

`core install` and `core update` use the same managed installation pipeline:

```sh
hsalc core install
hsalc core install --channel alpha
hsalc core install --channel stable --core-version v1.19.28
hsalc core update
hsalc core update --force
```

For official stable and alpha downloads, hsalc reads the release metadata,
chooses the exact asset for the current operating system and architecture,
enforces download and extraction limits, and verifies the asset's SHA-256
digest before selecting it. The staged executable is also invoked to obtain and
check its version. Every supervisor launch validates the current runtime
configuration; `core doctor` performs that check explicitly without starting a
long-running child.

Installed core files are immutable selections under the hsalc core directory.
An update creates or reuses a verified installation and atomically changes the
selected metadata rather than overwriting a running executable. If a different
core is selected while Mihomo is running, hsalc restarts it and waits for the
authenticated controller health check. A failed restart restores the previous
selection and attempts to start it again.

For an offline or privately supplied executable:

```sh
hsalc core install --from /path/to/mihomo
```

`--from` expects an uncompressed executable. hsalc copies it into managed
storage, hashes it, and checks its version. The operator remains responsible for
the provenance of a local file. `--from` conflicts with `--core-version`; exact
version selection applies only to the stable release channel.

Core inspection and maintenance commands are:

```sh
hsalc core info                 # installation, configuration, process, service
hsalc core verify               # verify selected metadata, file digest, version
hsalc core version              # selected release and executable version
hsalc core path                 # selected executable path
hsalc core doctor               # core, runtime config, supervisor, service checks
hsalc core remove --all         # remove managed core files after stopping and uninstalling the service
```

`core remove` requires `--all`, a stopped supervisor, and no installed
background service. It reconciles a verified orphan before deletion and does
not remove profiles, the generated secret, or other hsalc state.

### Start, supervision, and logs

```sh
hsalc core start
hsalc core start --wait 30
hsalc core start --foreground
hsalc core run
hsalc core stop --timeout 15
hsalc core restart --timeout 15
hsalc core logs --lines 200
hsalc core logs --follow
```

`core run` is the foreground supervisor. `core start --foreground` has the same
lifecycle behavior. An ordinary `core start` starts the installed current-user
service when present; otherwise it starts a detached supervisor. The command
waits for both the child process and its authenticated `/version` response.

Before every launch, hsalc materializes the effective YAML and runs:

```text
mihomo -t -d HOME -f RUNTIME_CONFIG
```

The supervised process is then started with `-d HOME -f RUNTIME_CONFIG`. The
controller secret is not placed in process arguments. Only one supervisor may
own a home directory at a time; an advisory lock prevents duplicate children.

Unexpected child exits and launch-preparation failures are retried
indefinitely. Consecutive failures wait 1, 2, 4, 8, 16, and then at most 30
seconds between attempts. Runtime state records the supervisor and child
process identifiers, restart count, last exit, and degraded state. A sustained
run clears the degraded state and resets the backoff sequence for a later exit.

`core stop` creates a private stop request, asks the child process group to
terminate, waits for a graceful exit, and force-stops it after the grace period.
Interrupt and termination signals received by the foreground supervisor use the
same shutdown path.

Mihomo output is written to `logs/mihomo.log`; supervisor events and validation
output use `logs/supervisor.log`. Managed logs are owner-only on Unix and are
bounded so a long-running process cannot grow them without limit. `core logs`
reads the Mihomo log; the controller `logs` command described later streams
records from the HTTP controller instead.

### Generated runtime configuration

The selected profile, or `config.yaml` when no profile is active, is compiled
into `runtime.yaml` and a content-addressed launch snapshot. On Unix, hsalc
uses a socket inside the protected runtime directory. On Windows, it sets the
controller address to loopback. It injects a random controller secret and
removes conflicting controller keys from the source profile. The logical
controller URL remains `http://127.0.0.1:9090`.

`controller.secret` and `runtime.yaml` are protected owner-only files on Unix.
When the default controller URL refers to the managed instance, hsalc reads the
secret automatically; normal commands therefore need no explicit `--secret`.
The source profile remains unchanged and can still be printed or exported
exactly.

Treat profiles as trusted configuration. Their provider paths, scripts, and
network settings are interpreted by Mihomo with the permissions of the process
that runs it.

## Background service and automatic startup

`setup` installs the service and enables automatic startup by default. Service
registration and automatic startup can also be managed separately:

```sh
hsalc service install
hsalc service install --no-start
hsalc service status
hsalc service start
hsalc service stop
hsalc service restart
hsalc service uninstall
```

`service status` distinguishes the local definition, manager registration,
automatic-start state, manager running state, and supervisor process state.
`service install` installs a startable current-user service but leaves automatic
startup disabled; use `autostart enable` when login startup is wanted. Service
start and stop do not change the automatic-start setting.

Automatic-startup commands only change the setting of an already installed
service:

```sh
hsalc autostart enable
hsalc autostart status
hsalc autostart disable
```

`autostart enable` and `autostart disable` never install, uninstall, start, or
stop the service. If no service is installed, they explain that
`hsalc service install` must be run first.

The backend is platform-specific:

| Platform | Current-user backend |
| --- | --- |
| macOS | A launchd LaunchAgent with `RunAtLoad` and keep-alive behavior. |
| Linux | A user systemd unit enabled for the user's service manager. |
| Windows | A Task Scheduler task triggered at user logon, with failure restart and no execution-time limit. |

These are current-user startup mechanisms. After a reboot, Mihomo starts when
that user logs in; this is not a machine-wide pre-login service. hsalc does not
install a privileged system service. Linux TUN preparation is the only managed
operation that requests elevation through the terminal. It grants
`CAP_NET_ADMIN` to the verified, content-addressed Mihomo binary through
`sudo setcap`. macOS requests administrator authorization when installing its
restricted privileged launcher.

Run setup and service commands as the logged-in user. In particular, do not run
them through `sudo`: macOS launch agents and Linux user services belong to the
user session and cannot be repaired by switching to a root session.

The service definition records the absolute paths to the hsalc executable and
home directory. Reinstall the service after moving or replacing the hsalc
executable at a different path.

## Network routing

TUN, desktop proxy settings, and shell proxy variables are grouped under
`network`:

```sh
hsalc network tun status
hsalc network tun prepare
hsalc network tun enable
hsalc network tun disable

hsalc network system-proxy status
hsalc network system-proxy enable
hsalc network system-proxy disable
```

For a managed core, `tun enable` prepares the selected binary before changing
Mihomo's configuration. `tun prepare` performs that step explicitly, which is
useful before unattended operation. Linux uses a file capability. macOS
installs root-owned, digest-verified copies of the launcher and Mihomo plus a
sudoers rule restricted to starting and stopping that exact launcher. The
ordinary current-user supervisor continues to own configuration, logging,
restart policy, and process state.

The desired TUN state and stack are stored in `settings.json`, merged into each
materialized configuration, and carried across restarts. On macOS, missing TUN
options receive safe defaults including the mixed stack, strict routing, and
TCP/UDP DNS interception; explicit profile values remain unchanged. Core
updates repeat privilege preparation before selecting the new process. Every
enable or disable operation reads the state back from Mihomo; an accepted
controller request is not reported as success when TUN initialization fails.

System-proxy enablement requires a healthy Mihomo mixed listener. Before the
first change, hsalc captures the exact settings it controls in
`system-proxy.json`. Disable and deinitialization restore that snapshot. A
managed stop restores the previous settings while retaining the desired state;
a later healthy start reapplies them. If another program changes the settings,
hsalc refuses to overwrite them unless `--force` is supplied explicitly.

The implementation checks every operating-system command and verifies the
settings after applying them. It does not invoke `sudo`:

| Platform | System-proxy backend |
| --- | --- |
| macOS | The active network service through `networksetup`, including HTTP, HTTPS, SOCKS, bypass, PAC, and auto-discovery state. |
| Linux desktop | GNOME `gsettings`, with the previous GVariant values retained for restoration. |
| Windows | Current-user Internet Settings with a WinINet settings-change notification. |

Headless Linux installations generally have no desktop settings backend. In
that case, print commands suitable for evaluation or a shell configuration:

```sh
# Bash or Zsh
eval "$(hsalc network proxy-env --shell bash)"
hsalc network proxy-env --shell bash >> ~/.bashrc

# Fish
hsalc network proxy-env --shell fish | source

# Remove the variables from the current Bash or Zsh process
eval "$(hsalc network proxy-env --shell bash --unset)"
```

The command reads `mixed-port`, `port`, and `socks-port` from Mihomo. For a
configuration file written before the core is reachable, provide explicit
`--http-port` and `--socks-port` values. PowerShell, Cmd, and Nushell syntax is
also supported. A child process cannot modify its parent shell, so the printed
commands must be evaluated, sourced, or saved by the caller.

Both proxy commands use the same default bypass policy: loopback addresses,
RFC 1918 private networks, and `.local` names. hsalc renders that policy in the
syntax expected by each operating system or shell consumer. On Windows it adds
the WinINet `<local>` token and converts private CIDRs to supported wildcard
patterns. Pass `--bypass` to replace the defaults.

## Clean removal

Preview complete removal interactively, or confirm it explicitly for a script:

```sh
hsalc setup deinit
hsalc setup deinit --yes
```

This stops the managed supervisor, unregisters the current-user service,
removes automatic-start definitions, and then removes the marked hsalc home,
including profiles, configuration, secrets, cores, logs, state, and lock files.
The ownership marker is validated before recursive deletion; an unmarked or
invalid directory is refused. The home is first renamed to a sibling removal
directory, so cancellation cannot expose a half-removed active home. A later
`setup deinit` cleans a validated removal directory left by an abrupt exit.

## Shell completions

The installer installs completion for the current shell by default. Generate a
script manually from the current command definition when a custom location is
preferred:

```sh
# Bash
hsalc completions bash > ~/.local/share/bash-completion/completions/hsalc

# Zsh; ensure this directory appears in fpath before compinit
hsalc completions zsh > ~/.local/share/zsh/site-functions/_hsalc

# Fish
hsalc completions fish > ~/.config/fish/completions/hsalc.fish
```

Start a new shell or reload its completion configuration after writing the
file. The generated scripts include global options and nested subcommands.

## Local lifecycle and live controller

`core` commands operate on the local installation owned by hsalc. Similar
top-level commands call the selected Mihomo controller directly, which is
useful for remote or independently managed instances. The distinction is
intentional:

| Local manager | Live controller |
| --- | --- |
| `hsalc core info` or `hsalc core status` | `hsalc status` queries live controller resources. |
| `hsalc core version` | `hsalc version` calls `GET /version`. |
| `hsalc core restart` | `hsalc restart` calls `POST /restart`. |
| `hsalc core update` | `hsalc update core` calls `POST /upgrade`. |
| `hsalc core logs` | `hsalc logs` streams `GET /logs`. |

Use `core restart` and `core update` for an hsalc-managed installation. The
controller `restart` and `update core` commands are retained for independently
managed or remote Mihomo processes. Controller self-update bypasses hsalc's
immutable store, digest metadata, health check, and rollback, so it should not
be used against an hsalc-managed core; the dedicated forms refuse that target.
The raw `api` command remains the explicit escape hatch.

## Controller access

Managed setup configures a loopback controller and secret automatically. To
operate an independently managed or remote Mihomo process, enable its external
controller and provide its address and secret:

```yaml
external-controller: 127.0.0.1:9090
secret: "replace-with-a-long-random-secret"
```

```sh
hsalc --controller http://127.0.0.1:9090 \
  --secret-file "$HOME/.config/mihomo/controller.secret" status
```

The controller defaults to `http://127.0.0.1:9090`. Keep it on loopback unless
remote access is intentional. For a remote controller, use an authenticated
private network or HTTPS, apply firewall restrictions, and configure a
non-empty secret. Prefer `--secret-file` over a command-line secret so it is not
placed in shell history or process arguments. Credentials embedded in
`--controller` URLs are rejected.

`--insecure` disables controller TLS certificate verification. It is intended
only when the certificate has been verified through another trusted mechanism;
it does not make an exposed controller safe.

Profile and setup downloads have a separate `--allow-invalid-cert` option. It
does not change controller TLS verification and carries the same interception
risk.

`config show` and normal `config patch` success output recursively redact common
secret-bearing fields. The raw `api` command, exact profile output, and inline
configuration arguments are not a secret-storage boundary. Reload, controller
restart, controller update, and storage-set success messages report metadata
rather than echoing submitted payloads or values.

## Command hierarchy

Values in brackets are optional. `...` means one or more values or a repeatable
option.

```text
hsalc [GLOBAL OPTIONS] <COMMAND>
├── setup [SOURCE] [--name NAME] [--channel (stable | alpha)]
│   [--core-version TAG | --from PATH] [--force]
│   [--allow-invalid-cert] [--no-autostart] [--no-start | --system-proxy]
│   └── deinit [--yes]
├── core
│   ├── info
│   ├── install [--channel (stable | alpha)]
│   │   [--core-version TAG | --from PATH] [--force]
│   ├── update [--channel (stable | alpha)]
│   │   [--core-version TAG | --from PATH] [--force]
│   ├── verify
│   ├── version
│   ├── path
│   ├── remove --all
│   ├── start [--foreground] [--wait SECONDS]
│   ├── run
│   ├── stop [--timeout SECONDS]
│   ├── restart [--timeout SECONDS]
│   ├── logs [--follow] [--lines N]
│   └── doctor
├── service
│   ├── install [--no-start]
│   ├── uninstall
│   ├── start
│   ├── stop
│   ├── restart
│   └── status
├── autostart
│   ├── enable
│   ├── disable
│   └── status
├── network
│   ├── tun
│   │   ├── status
│   │   ├── prepare
│   │   ├── enable [--stack (mixed | gvisor | system)]
│   │   └── disable
│   ├── system-proxy
│   │   ├── status
│   │   ├── enable [--host HOST] [--port PORT] [--bypass HOSTS...] [--force]
│   │   └── disable [--force]
│   └── proxy-env [--shell SHELL] [--unset] [--host HOST]
│       [--http-port PORT] [--socks-port PORT] [--bypass HOSTS...]
├── completions (bash | zsh | fish)
├── status
├── version
├── proxy
│   ├── list [--match TEXT]
│   ├── get NAME
│   ├── select GROUP NODE
│   ├── unselect GROUP
│   └── delay NAME [--url URL] [--timeout MILLISECONDS] [--expected STATUS]
├── group
│   ├── list [--match TEXT]
│   ├── get NAME
│   └── delay NAME [--url URL] [--timeout MILLISECONDS] [--expected STATUS]
├── provider
│   ├── proxy
│   │   ├── list [--match TEXT]
│   │   ├── get PROVIDER
│   │   ├── update PROVIDER
│   │   ├── healthcheck PROVIDER
│   │   ├── node PROVIDER NODE
│   │   └── delay PROVIDER NODE [--url URL] [--timeout MILLISECONDS]
│   │       [--expected STATUS]
│   └── rule
│       ├── list [--match TEXT]
│       └── update PROVIDER
├── rule
│   ├── list [--match TEXT] [--proxy NAME] [--type TYPE]
│   ├── disable INDEX...
│   └── enable INDEX...
├── connection
│   ├── list [--match TEXT]
│   ├── watch [--interval MILLISECONDS] [--count N] [--match TEXT]
│   ├── close ID
│   └── close-all
├── logs [--level LEVEL] [--structured] [--count N]
├── traffic [--count N]
├── memory [--count N]
├── config
│   ├── show
│   ├── patch (--data VALUE | --file PATH | --set KEY=VALUE...)
│   ├── reload [--path PATH] [--payload YAML] [--force]
│   ├── mode
│   │   ├── get
│   │   └── set (rule | global | direct)
│   └── geo-update [--path PATH] [--payload VALUE]
├── profile [--data-dir PATH]
│   ├── list
│   ├── add SOURCE [--name NAME] [--force] [--activate]
│   │   [--allow-invalid-cert]
│   ├── get NAME
│   ├── activate NAME [--force]
│   ├── update NAME [--allow-invalid-cert] [--force]
│   ├── update-all [--allow-invalid-cert] [--force]
│   ├── remove NAME [--force]
│   ├── rename NAME NEW_NAME
│   ├── cat NAME
│   └── export NAME DESTINATION
├── dns
│   └── query NAME [--type RECORD_TYPE]
├── cache
│   └── flush [dns | fakeip | all]
├── restart [--path PATH] [--payload VALUE]
├── update
│   ├── core [--channel (release | alpha | auto)] [--force]
│   │   [--path PATH] [--payload VALUE]
│   └── geo [--path PATH] [--payload VALUE]
├── storage
│   ├── get KEY
│   ├── set KEY VALUE
│   └── delete KEY
├── debug
│   ├── gc
│   └── pprof [REPORT] [--raw] [--file PATH]
├── api METHOD PATH [--query KEY=VALUE]... [--data VALUE]
└── help [COMMAND]...
```

All global options may be placed before or after a subcommand. Run `hsalc help`,
`hsalc help <command>`, or `hsalc <command> --help` for generated usage.

`METHOD` is `get`, `post`, `put`, `patch`, or `delete`. Log levels are `debug`,
`info`, `warning`, and `error`. Delay tests default to
`https://www.gstatic.com/generate_204` with a 5000 ms timeout. `--expected`
accepts a status such as `204` or a range such as `200-299`. Stream count zero
follows until interruption. Connection watch intervals must be at least 100 ms.
Delay requests allow at least the requested latency timeout plus one second,
even when the global request timeout is lower.

Plural and compatibility aliases include `proxies`, `groups`, `providers`,
`rules`, `connections`, `settings`, `profiles`, and `upgrade`. `core info` also
accepts `core status`. `get` accepts `show` where applicable. Profile `add`,
`activate`, and `remove` accept `import`, `use`, and `delete`; proxy `unselect`
accepts `unfix`.

## Profile management

Profiles are local managed configurations, not Mihomo proxy-provider records. A
source may be a local YAML file, `-`, or an HTTP(S) subscription.

```sh
hsalc profile add ./home.yaml
hsalc profile add 'https://profiles.example/subscription.yaml' \
  --name travel --activate
curl -fsS https://example.com/profile.yaml | \
  hsalc profile add - --name piped-profile

hsalc profile list
hsalc profile get travel
hsalc profile update travel
hsalc profile update-all
hsalc profile activate travel
hsalc profile rename travel roaming
hsalc profile cat roaming
hsalc profile export roaming ./backup/roaming.yaml
hsalc profile remove roaming --force
```

`get`, `activate`, `update`, `remove`, `rename`, `cat`, and `export` accept a
case-insensitive name or stable profile identifier. `add --force` replaces a
same-name entry. Removing the active entry requires `--force`.

Adding or activating a profile while the managed supervisor is stopped updates
the desired local selection without requiring a controller. When it is running,
activation sends the compiled document inline through `PUT /configs`. Updating
or replacing an active profile reloads it immediately. A failed active-profile
reload restores the previous local document and index when possible.

Each source is limited to 32 MiB, must be non-empty UTF-8, and must parse as a
top-level YAML mapping. Remote source paths, credentials, and query strings are
redacted from displayed metadata. Local profile documents and the index use
synced atomic replacement and an advisory mutation lock. `profile cat` and
`profile export ... -` write the exact stored bytes regardless of output format.

Standard-input profiles have no reusable source. `profile update` rejects them
and `profile update-all` skips them. For a managed installation, removing the
active profile validates and applies `config.yaml` as the fallback. An
independently managed controller is not changed by local profile removal.

## Structured input and raw controller access

Configuration and storage commands accept JSON or YAML:

```sh
hsalc config patch --data '{"mode":"global"}'
hsalc config patch --file ./runtime-patch.yaml
hsalc config patch --set mode=rule
hsalc network tun enable
hsalc storage set automation/state @state.json
```

For `--data` and storage values, `@PATH` reads a file and `@-` reads standard
input. A configuration `--file -` also reads standard input. Dotted `--set`
assignments construct nested objects. Valid JSON scalars retain their types;
other unquoted text remains a string.

The raw command provides forward-compatible controller access:

```sh
hsalc --output json api get /version
hsalc api get /dns/query --query name=example.com --query type=A
hsalc api patch /configs --data @patch.yaml
```

Dynamic proxy, group, provider, connection, and storage names are percent-
encoded as individual path segments.

## Output and scripting

Choose a format with `--output`/`-o` or `HSALC_OUTPUT`:

| Format | Behavior |
| --- | --- |
| `table` | Compact, colored sections and resource-aware tables; the default. |
| `json` | Deterministic pretty JSON. Streams are NDJSON. |
| `yaml` | Deterministic YAML. Stream records are separate documents. |
| `raw` | Unquoted scalars, compact structured values, and exact raw bodies. |

Most successful mutations in JSON and YAML use an envelope containing `ok`,
`action`, and optional `details`. `--quiet` suppresses successful mutation
messages but not result data. Errors go to standard error and return status 1;
invalid command-line usage is normally status 2. Use `--color auto`,
`--color always`, or `--color never`; automatic mode honors terminal capability
and standard color environment variables.

On `Ctrl-C` or a termination signal during a managed mutation, hsalc cancels
the active subprocess, releases the lifecycle lock, reports the observed core,
configuration, and supervisor state, and exits with status 130. Completed
atomic replacements remain committed. The report points to `service status`
and `core doctor` for verification when an operating-system service action may
have completed at the cancellation boundary.

```sh
hsalc --output json core info > core.json
hsalc --output json status > status.json
hsalc --output json traffic --count 10 > traffic.ndjson
hsalc --quiet proxy select 'Proxy' 'Hong Kong 01'
hsalc --output json connection list --match example.com > connections.json
```

The root `status` performs its controller requests concurrently. List filters
are case-insensitive and inspect names and nested values. Rule filters combine
with logical AND.

## Home directory and managed files

The hsalc home is selected in this order:

1. `--home PATH`
2. `HSALC_HOME`
3. `%APPDATA%\hsalc` on Windows
4. `$XDG_CONFIG_HOME/hsalc`
5. `$HOME/.config/hsalc`

`profile --data-dir PATH` remains available as a profile-store override. For a
single coherent managed installation, prefer the global `--home` option so the
supervisor, core store, profiles, and service all refer to the same directory.

The home contains:

| Path | Purpose |
| --- | --- |
| `.hsalc-home` | Ownership marker that prevents accidentally repurposing an unrelated directory. |
| `config.yaml` | Default configuration used when no local profile is active. |
| `profiles.json`, `profiles/` | Profile index and exact source documents. |
| `controller.secret` | Generated controller bearer secret. |
| `settings.json` | Managed controller settings. |
| `system-proxy.json` | Desired system proxy, exact previous settings, and last applied snapshot. |
| `system-proxy.lock` | Cross-process lock for proxy inspection, application, and restoration. |
| `runtime.yaml` | Generated effective configuration supplied to Mihomo. |
| `runtime/` | Content-addressed runtime snapshots used for validated launches. |
| `core-current.json` | Atomically selected core metadata. |
| `cores/` | Verified immutable core installations. |
| `runtime.json` | Informational supervisor and child state. |
| `daemon.lock` | Advisory single-supervisor lock. |
| `stop.request` | Transient graceful-stop marker. |
| `logs/mihomo.log` | Bounded Mihomo output. |
| `logs/supervisor.log` | Bounded supervisor and validation events. |
| `service.json`, `service-task.xml` | Windows task receipt and restart policy. |
| `service.plist` | macOS launchd definition used for manual and automatic starts. |

On Unix, hsalc restricts managed directories to `0700`, normal files to `0600`,
and installed executables to `0700`. Important writes use synced atomic
replacement. Operating-system advisory locks are released automatically when a
process exits. A new home must be empty; an existing unmarked directory is
accepted only when all of its entries are recognized state files or YAML
inputs.

Platform registration artifacts are:

- macOS: the managed `service.plist`, plus a copy in
  `~/Library/LaunchAgents/io.github.hsalc.mihomo.HASH.plist` only while
  automatic startup is enabled
- Linux: `$XDG_CONFIG_HOME/systemd/user/hsalc-HASH.service`, or the equivalent
  under `~/.config`
- Windows: a Task Scheduler entry named `hsalc-HASH`; `service.json` records
  local installation state

`HASH` is derived from the absolute managed home, so separate homes do not
control each other's background process.

## Environment variables and global options

| Option | Environment | Default | Purpose |
| --- | --- | --- | --- |
| `--home PATH` | `HSALC_HOME` | platform-specific | Core, configuration, profile, state, and log home. |
| `--controller`, `-c` | `HSALC_CONTROLLER` | `http://127.0.0.1:9090` | Controller base URL; a path prefix is preserved. |
| `--secret`, `-s` | `HSALC_SECRET` | managed secret or unset | Controller bearer secret. |
| `--secret-file PATH` | `HSALC_SECRET_FILE` | unset | Read the secret from a file and trim trailing CR/LF. |
| `--unix-socket PATH` | `HSALC_SOCKET` | unset | Use a Unix-domain controller socket. Unix only. |
| `--request-timeout SECONDS` | `HSALC_TIMEOUT` | `10` | Request timeout; streaming commands are exempt. |
| `--connect-timeout SECONDS` | — | `5` | TCP/TLS connection timeout. |
| `--insecure`, `-k` | — | off | Accept invalid controller TLS certificates. |
| `--output`, `-o` | `HSALC_OUTPUT` | `table` | `table`, `json`, `yaml`, or `raw`. |
| `--color` | `HSALC_COLOR` | `auto` | `auto`, `always`, or `never` for human-readable output. |
| `--quiet`, `-q` | — | off | Suppress successful mutation messages. |
| `--help`, `-h` | — | — | Print command help. |
| `--version`, `-V` | — | — | Print the hsalc executable version. |

`--secret` and `--secret-file` are mutually exclusive. Request and connection
timeouts must each be at least one second. Managed-secret discovery occurs only
when the selected controller URL matches the configured managed loopback
controller.

## Unix-domain controller sockets

An independently configured Mihomo process can expose its controller through a
filesystem socket:

```yaml
external-controller-unix: /run/user/1000/mihomo.sock
```

```sh
hsalc --unix-socket /run/user/1000/mihomo.sock status
```

The HTTP controller URL is still used to construct request paths and must remain
a valid `http://` or `https://` URL. The socket replaces the network transport.
Protect the socket and all parent directories with filesystem permissions.
Windows named-pipe controller transport is not currently implemented.

On Unix, the hsalc-managed runtime selects its protected socket automatically;
`--unix-socket` remains available for an independently managed process. On
Windows, the managed runtime uses loopback TCP because named-pipe transport is
not implemented.

## Controller endpoint coverage

Dedicated commands cover these Mihomo resources:

| Commands | Methods and routes |
| --- | --- |
| `status`, `version` | `GET /version`; `status` also reads `/configs`, `/connections`, `/group`, and `/rules`. |
| `proxy` | `GET /proxies`, `GET/PUT/DELETE /proxies/:name`, and `GET /proxies/:name/delay`. |
| `group` | `GET /group`, `GET /group/:name`, and `GET /group/:name/delay`. |
| `provider proxy` | Proxy-provider collection, update, health-check, node, and node-delay routes. |
| `provider rule` | `GET /providers/rules` and `PUT /providers/rules/:provider`. |
| `rule` | `GET /rules` and `PATCH /rules/disable`. |
| `connection` | `GET /connections`, streamed connections, and connection deletion routes. |
| `logs`, `traffic`, `memory` | Streamed `GET /logs`, `GET /traffic`, and `GET /memory`. |
| `config` | `GET/PATCH/PUT /configs` and `POST /configs/geo`. |
| `dns`, `cache` | `GET /dns/query` and DNS/fake-IP cache flush routes. |
| `restart` | `POST /restart`. |
| `update` | `POST /upgrade` and `POST /upgrade/geo`. |
| `storage` | `GET/PUT/DELETE /storage/:key`. |
| `debug` | `PUT /debug/gc` and `GET /debug/pprof/:report`. |
| `api` | Arbitrary `GET`, `POST`, `PUT`, `PATCH`, or `DELETE` path. |

Controller capabilities vary by Mihomo version and build. Older or specialized
builds may return `404 Not Found` for some routes. The raw `api` command remains
available for newer routes and fields.

## Limitations and security boundaries

- Automatic startup is current-user only and occurs at login. hsalc does not
  install a machine-wide boot service. TUN preparation is the only operation
  that installs or invokes privileged platform support.
- Linux TUN preparation grants the selected Mihomo binary `CAP_NET_ADMIN`.
  macOS TUN preparation installs a narrowly permitted root launcher. Review
  profiles before granting either mechanism elevated networking privileges.
- Linux background startup requires a working user systemd session. Other Linux
  init systems can still use `core run` or `core start` without installed
  automatic startup.
- Linux system-proxy control requires a working GNOME `gsettings` session.
  Headless servers should use `network proxy-env` and evaluate or save its
  output in the intended shell.
- A detached `core start` without an installed service starts a background
  supervisor but does not register startup for a future login.
- Moving the hsalc executable or home directory invalidates an installed service
  definition until it is reinstalled.
- A remote core must expose a reachable controller. hsalc does not tunnel or
  discover remote controller traffic.
- Profile source downloads happen on the machine running hsalc. Active profile
  reloads are sent inline, so controller and profile storage need not share a
  filesystem.
- Relative configuration paths are interpreted from Mihomo's managed home.
  Independently managed processes may require external paths to be listed in
  their `SAFE_PATHS` environment variable.
- Ordinary controller responses are limited to 32 MiB and individual streamed
  records to 16 MiB. Diagnostic reports are streamed without that ordinary
  response cap.
- Profile documents and the index are atomic individually, but local files and
  a remote controller cannot form one atomic transaction. After an interrupted
  remote profile mutation, run `profile activate NAME` to reconcile it.
- Official release verification authenticates the downloaded bytes against the
  digest returned in release metadata. A locally imported `--from` executable
  has no upstream authenticity guarantee.
- The Unix controller socket option is unavailable on Windows, and named-pipe
  controller transport is not implemented.

## Maintainer releases

`scripts/release.sh VERSION` validates the checkout, updates the package
version when necessary, runs the complete local release checks, creates an
annotated `vVERSION` tag, and atomically pushes `main` and the tag. The tag
starts the release workflow, which builds platform archives, publishes the
crate, and creates the GitHub release.

The first crates.io release needs a `CARGO_REGISTRY_TOKEN` repository secret.
After that release, configure crates.io trusted publishing for repository
`waterlens/hsalc` and workflow `release.yml`, then remove the long-lived secret.
The workflow automatically uses trusted publishing when the secret is absent.

## License

Licensed under either of the Apache License, Version 2.0 or the MIT license, at
your option. See `LICENSE-APACHE` and `LICENSE-MIT`.
