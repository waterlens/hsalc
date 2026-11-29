use std::path::PathBuf;

use assert_cmd::Command;
use predicates::prelude::*;
#[cfg(unix)]
use serde_json::Value;
use tempfile::{TempDir, tempdir};

fn hsalc() -> Command {
    assert_cmd::cargo::cargo_bin_cmd!("hsalc")
}

struct Sandbox {
    _directory: TempDir,
    #[cfg(unix)]
    root: PathBuf,
    home: PathBuf,
    operating_system_home: PathBuf,
    trace: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let directory = tempdir().expect("create lifecycle test directory");
        let root = directory.path().to_owned();
        let home = root.join("hsalc-home");
        let operating_system_home = root.join("os-home");
        std::fs::create_dir_all(&operating_system_home)
            .expect("create isolated operating-system home");
        Self {
            _directory: directory,
            trace: root.join("fake-mihomo.trace"),
            #[cfg(unix)]
            root,
            home,
            operating_system_home,
        }
    }

    fn command(&self) -> Command {
        let mut command = hsalc();
        command
            .env("HSALC_HOME", &self.home)
            .env("HOME", &self.operating_system_home)
            .env(
                "XDG_CONFIG_HOME",
                self.operating_system_home.join(".config"),
            )
            .env("APPDATA", self.operating_system_home.join("AppData"))
            .env("FAKE_MIHOMO_TRACE", &self.trace)
            .env_remove("HSALC_CONTROLLER")
            .env_remove("HSALC_SECRET")
            .env_remove("HSALC_SECRET_FILE")
            .env_remove("HSALC_SOCKET")
            .env_remove("HSALC_OUTPUT")
            .env_remove("SUDO_USER");
        command
    }

    #[cfg(unix)]
    fn fake_core(&self) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let path = self.root.join("fake-mihomo");
        std::fs::write(
            &path,
            r#"#!/bin/sh
if [ -n "${FAKE_MIHOMO_TRACE:-}" ]; then
  printf '%s\n' "$*" >> "$FAKE_MIHOMO_TRACE"
fi
if [ "$1" = "-v" ]; then
  printf '%s\n' 'Mihomo Meta v9.9.9 linux amd64 with go1.24.0 2026-07-11'
  exit 0
fi
if [ "$1" = "-t" ]; then
  shift
  home=''
  config=''
  while [ "$#" -gt 0 ]; do
    case "$1" in
      -d) home=$2; shift 2 ;;
      -f) config=$2; shift 2 ;;
      *) shift ;;
    esac
  done
  [ -n "$home" ] && [ -d "$home" ] || exit 21
  [ -n "$config" ] && [ -f "$config" ] || exit 22
  grep -q '^external-controller' "$config" || exit 23
  grep -q '^secret:' "$config" || exit 24
  exit 0
fi
trap 'exit 0' TERM INT
while :; do sleep 1; done
"#,
        )
        .expect("write fake Mihomo executable");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("make fake Mihomo executable");
        path
    }

    #[cfg(target_os = "macos")]
    fn launchctl_bootstrap_failure_path(&self) -> String {
        use std::os::unix::fs::PermissionsExt;

        let tools = self.root.join("tools");
        std::fs::create_dir(&tools).expect("create fake tool directory");
        let launchctl = tools.join("launchctl");
        std::fs::write(
            &launchctl,
            r#"#!/bin/sh
case "$1" in
  print) printf '%s\n' 'Could not find service' >&2; exit 113 ;;
  bootstrap) printf '%s\n' 'Bootstrap failed: 5: Input/output error Try re-running the command as root for richer errors.' >&2; exit 5 ;;
  *) exit 0 ;;
esac
"#,
        )
        .expect("write fake launchctl");
        std::fs::set_permissions(&launchctl, std::fs::Permissions::from_mode(0o700))
            .expect("make fake launchctl executable");
        format!("{}:/usr/bin:/bin", tools.display())
    }

    #[cfg(unix)]
    fn write_profile(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.root.join(name);
        std::fs::write(&path, contents).expect("write profile fixture");
        path
    }
}

#[cfg(unix)]
fn successful_json(mut command: Command) -> Value {
    let output = command.assert().success().get_output().stdout.clone();
    serde_json::from_slice(&output).expect("command stdout should be JSON")
}

#[test]
fn setup_guards_and_completion_generation_work() {
    hsalc()
        .args(["setup", "--no-start", "--system-proxy"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));

    for shell in ["bash", "zsh", "fish"] {
        hsalc()
            .args(["completions", shell])
            .assert()
            .success()
            .stdout(predicate::str::contains("hsalc"));
    }
}

#[test]
fn service_status_uses_compact_sections_in_human_output() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .command()
        .args(["--color", "never", "service", "status"])
        .output()
        .expect("run service status");
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("status output should be UTF-8");
    assert!(stdout.contains("SERVICE\n"));
    assert!(stdout.contains("SUPERVISOR\n"));
    assert!(!stdout.contains("FIELD"));
    assert!(!stdout.contains("{\""));
    assert!(stdout.lines().all(|line| line.chars().count() <= 140));
}

#[test]
fn autostart_requires_an_existing_service_without_installing_one() {
    let sandbox = Sandbox::new();
    sandbox
        .command()
        .args(["autostart", "enable"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("hsalc service install"));
    assert!(!sandbox.home.join("service.plist").exists());
    assert!(!sandbox.home.join("service.json").exists());
    assert!(!sandbox.home.join("service-task.xml").exists());
    assert!(!sandbox.home.exists());
}

#[cfg(unix)]
#[test]
fn current_user_service_commands_reject_sudo_before_writing_files() {
    let sandbox = Sandbox::new();
    sandbox
        .command()
        .env("SUDO_USER", "original-user")
        .args(["service", "install", "--no-start"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("without sudo"));
    assert!(!sandbox.home.exists());
}

#[cfg(target_os = "macos")]
#[test]
fn launchd_bootstrap_failure_is_actionable_and_rejects_sudo() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    sandbox
        .command()
        .args([
            "setup",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();

    let path = sandbox.launchctl_bootstrap_failure_path();

    sandbox
        .command()
        .env("PATH", &path)
        .args(["service", "install", "--no-start"])
        .assert()
        .success();
    sandbox
        .command()
        .env("PATH", path)
        .args(["service", "start"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("Do not run hsalc with sudo"))
        .stderr(predicate::str::contains("hsalc service status"))
        .stderr(predicate::str::contains("re-running the command as root").not());
}

#[cfg(target_os = "macos")]
#[test]
fn first_setup_cleans_up_after_a_launchd_bootstrap_failure() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let path = sandbox.launchctl_bootstrap_failure_path();
    sandbox
        .command()
        .env("PATH", path)
        .args([
            "setup",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "launchd rejected the background-service definition",
        ))
        .stderr(predicate::str::contains("hsalc service status"))
        .stderr(predicate::str::contains("re-running the command as root").not());
    assert!(!sandbox.home.join("service.plist").exists());
}

#[test]
fn command_guards_reject_unsafe_or_conflicting_requests_without_network_access() {
    let sandbox = Sandbox::new();

    sandbox
        .command()
        .args(["core", "remove"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("requires --all"));

    sandbox
        .command()
        .args([
            "core",
            "install",
            "--channel",
            "alpha",
            "--core-version",
            "v1.2.3",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--core-version can only be used with the stable channel",
        ));

    sandbox
        .command()
        .args([
            "core",
            "install",
            "--from",
            "local-core",
            "--core-version",
            "v1.2.3",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("cannot be used with"));

    sandbox
        .command()
        .args(["core", "stop", "--timeout", "0"])
        .assert()
        .failure();
}

#[test]
fn local_lifecycle_repair_does_not_require_controller_configuration() {
    let sandbox = Sandbox::new();
    std::fs::create_dir_all(&sandbox.home).expect("create managed home");
    std::fs::write(sandbox.home.join("core-current.json"), b"{}")
        .expect("write intentionally invalid core metadata");
    std::fs::write(sandbox.home.join("controller.secret"), b"")
        .expect("write intentionally empty secret");
    std::fs::write(sandbox.home.join("settings.json"), b"not JSON")
        .expect("write intentionally invalid settings");

    sandbox
        .command()
        .args([
            "--controller",
            "not a controller URL",
            "--secret-file",
            "missing.secret",
            "--output",
            "json",
            "core",
            "stop",
            "--timeout",
            "1",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(r#""action": "core.stop""#));
}

#[cfg(unix)]
#[test]
fn imported_core_supports_verify_version_path_and_info() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();

    let mut install = sandbox.command();
    install.args([
        "--output",
        "json",
        "core",
        "install",
        "--from",
        fake_core.to_str().expect("fake core path should be UTF-8"),
    ]);
    let installed = successful_json(install);
    assert_eq!(installed["ok"], true);
    assert_eq!(installed["action"], "core.install");
    assert_eq!(installed["details"]["status"], "installed");
    let selected_path = PathBuf::from(
        installed["details"]["core"]["path"]
            .as_str()
            .expect("install output should contain selected path"),
    );
    assert!(selected_path.is_file());
    assert!(selected_path.starts_with(sandbox.home.join("cores")));
    assert_eq!(
        std::fs::metadata(&selected_path)
            .expect("inspect selected executable")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );

    let mut verify = sandbox.command();
    verify.args(["--output", "json", "core", "verify"]);
    let verified = successful_json(verify);
    assert_eq!(verified["path"], selected_path.to_string_lossy().as_ref());
    assert_eq!(verified["metadata"]["origin"], "import");
    assert_eq!(
        verified["metadata"]["version"],
        "Mihomo Meta v9.9.9 linux amd64 with go1.24.0 2026-07-11"
    );

    let mut version = sandbox.command();
    version.args(["--output", "json", "core", "version"]);
    let version = successful_json(version);
    assert_eq!(version, verified);

    let mut path = sandbox.command();
    path.args(["--output", "json", "core", "path"]);
    assert_eq!(
        successful_json(path),
        Value::String(selected_path.display().to_string())
    );

    let mut info = sandbox.command();
    info.args(["--output", "json", "core", "info"]);
    let info = successful_json(info);
    assert_eq!(
        info["core"]["path"],
        selected_path.to_string_lossy().as_ref()
    );
    assert_eq!(info["supervisor"]["running"], false);
    assert_eq!(info["service"]["installed"], false);

    let trace = std::fs::read_to_string(&sandbox.trace).expect("read fake core trace");
    assert!(trace.lines().filter(|line| *line == "-v").count() >= 2);
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines)]
fn setup_generates_private_runtime_files_without_starting_or_installing_a_service() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let source = b"mode: rule\nexternal-controller: 0.0.0.0:9999\nexternal-controller-unix: /tmp/unsafe.sock\nexternal-controller-pipe: unsafe-pipe\nsecret: source-secret\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n";
    let profile = sandbox.write_profile("source.yaml", source);

    let mut setup = sandbox.command();
    setup.args([
        "--output",
        "json",
        "setup",
        profile.to_str().expect("profile path should be UTF-8"),
        "--name",
        "local",
        "--from",
        fake_core.to_str().expect("fake core path should be UTF-8"),
        "--no-autostart",
        "--no-start",
    ]);
    let result = successful_json(setup);
    assert_eq!(result["ok"], true);
    assert_eq!(result["details"]["running"], false);
    assert_eq!(result["details"]["service"]["installed"], false);

    for directory in [
        sandbox.home.clone(),
        sandbox.home.join("profiles"),
        sandbox.home.join("cores"),
    ] {
        let mode = std::fs::metadata(&directory)
            .expect("managed directory should exist")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode,
            0o700,
            "unexpected permissions for {}",
            directory.display()
        );
    }
    for file in [
        sandbox.home.join("config.yaml"),
        sandbox.home.join("controller.secret"),
        sandbox.home.join("settings.json"),
        sandbox.home.join("runtime.yaml"),
        sandbox.home.join("profiles.json"),
        sandbox.home.join("core-current.json"),
    ] {
        let mode = std::fs::metadata(&file)
            .unwrap_or_else(|error| panic!("{} should exist: {error}", file.display()))
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "unexpected permissions for {}", file.display());
    }

    let index: Value = serde_json::from_slice(
        &std::fs::read(sandbox.home.join("profiles.json")).expect("read profile index"),
    )
    .expect("profile index should be JSON");
    let stored_relative = index["profiles"][0]["file"]
        .as_str()
        .expect("profile index should contain a document path");
    let stored_profile = sandbox.home.join(stored_relative);
    assert_eq!(
        std::fs::read(&stored_profile).expect("read stored profile"),
        source
    );
    assert_eq!(
        std::fs::metadata(&stored_profile)
            .expect("inspect stored profile")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    let secret = std::fs::read_to_string(sandbox.home.join("controller.secret"))
        .expect("read generated secret");
    let secret = secret.trim_end();
    assert_eq!(secret.len(), 64);
    assert!(secret.bytes().all(|byte| byte.is_ascii_hexdigit()));

    let runtime: serde_yaml::Value = serde_yaml::from_slice(
        &std::fs::read(sandbox.home.join("runtime.yaml")).expect("read runtime config"),
    )
    .expect("runtime config should be YAML");
    assert_eq!(runtime["mode"], "rule");
    assert!(runtime.get("external-controller").is_none());
    assert_eq!(runtime["secret"], secret);
    assert_eq!(
        runtime["external-controller-unix"],
        sandbox
            .home
            .join("runtime/mihomo.sock")
            .display()
            .to_string()
    );
    assert!(runtime.get("external-controller-pipe").is_none());

    assert!(!sandbox.home.join("service.json").exists());
    if let Some(definition) = result["details"]["service"]["definition"].as_str() {
        let definition = PathBuf::from(definition);
        assert!(!definition.exists());
        assert!(
            definition.starts_with(&sandbox.operating_system_home)
                || definition.starts_with(&sandbox.home),
            "service status escaped the isolated test directories: {}",
            definition.display()
        );
    }
}

#[cfg(unix)]
#[test]
fn deinit_removes_the_complete_managed_home() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let profile = sandbox.write_profile(
        "source.yaml",
        b"mode: rule\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );

    sandbox
        .command()
        .args([
            "setup",
            profile.to_str().expect("profile path should be UTF-8"),
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();
    assert!(sandbox.home.join("core-current.json").is_file());

    #[cfg(target_os = "macos")]
    let automatic_definition = {
        let mut status = sandbox.command();
        status.args(["--output", "json", "service", "status"]);
        let status = successful_json(status);
        let service_name = status["service"]["name"]
            .as_str()
            .expect("service state should include its name");
        let suffix = service_name
            .strip_prefix("hsalc-")
            .expect("service name should contain its identity");
        let definition = sandbox
            .operating_system_home
            .join("Library/LaunchAgents")
            .join(format!("io.github.hsalc.mihomo.{suffix}.plist"));
        std::fs::create_dir_all(definition.parent().unwrap())
            .expect("create launch-agent directory");
        std::fs::write(&definition, b"stale definition\n").expect("write stale definition");
        definition
    };
    std::fs::write(sandbox.home.join("runtime.json"), b"not valid JSON")
        .expect("write stale supervisor state");

    let mut deinit = sandbox.command();
    deinit.args(["--output", "json", "setup", "deinit", "--yes"]);
    let result = successful_json(deinit);
    assert_eq!(result["ok"], true);
    assert_eq!(result["action"], "setup.deinit");
    assert_eq!(result["details"]["homeRemoved"], true);
    assert_eq!(result["details"]["recoveredStaleState"], true);
    assert!(!sandbox.home.exists());
    #[cfg(target_os = "macos")]
    assert!(!automatic_definition.exists());

    let mut repeated = sandbox.command();
    repeated.args(["--output", "json", "setup", "deinit", "--yes"]);
    let repeated = successful_json(repeated);
    assert_eq!(repeated["details"]["homeRemoved"], false);
    assert!(!sandbox.home.exists());
}

#[cfg(unix)]
#[test]
fn interrupt_reports_state_and_releases_the_lifecycle_lock() {
    use std::{process::Stdio, thread, time::Duration};

    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    let slow_core = sandbox.root.join("slow-mihomo");
    std::fs::write(
        &slow_core,
        "#!/bin/sh\nif [ \"$1\" = \"-v\" ]; then while :; do :; done; fi\nexit 0\n",
    )
    .expect("write slow core");
    std::fs::set_permissions(&slow_core, std::fs::Permissions::from_mode(0o700))
        .expect("make slow core executable");

    let child = std::process::Command::new(assert_cmd::cargo::cargo_bin!("hsalc"))
        .env("HSALC_HOME", &sandbox.home)
        .env("HOME", &sandbox.operating_system_home)
        .env(
            "XDG_CONFIG_HOME",
            sandbox.operating_system_home.join(".config"),
        )
        .env_remove("HSALC_CONTROLLER")
        .env_remove("HSALC_SECRET")
        .env_remove("HSALC_SECRET_FILE")
        .env_remove("HSALC_SOCKET")
        .args([
            "core",
            "install",
            "--from",
            slow_core.to_str().expect("slow core path should be UTF-8"),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start interruptible installation");
    thread::sleep(Duration::from_millis(400));
    let signal = std::process::Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .expect("send interrupt");
    assert!(signal.success());
    let interrupted = child
        .wait_with_output()
        .expect("wait for interrupted command");
    assert_eq!(interrupted.status.code(), Some(130));
    let stderr = String::from_utf8(interrupted.stderr).expect("stderr should be UTF-8");
    assert!(stderr.contains("Interrupted: hsalc core install"));
    assert!(stderr.contains("Lifecycle lock released"));
    assert!(stderr.contains("hsalc core doctor"));

    sandbox
        .command()
        .args(["core", "stop", "--timeout", "1"])
        .assert()
        .success();
}

#[cfg(unix)]
#[test]
fn stopped_profile_activation_is_validated_by_doctor_without_controller_access() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let first = sandbox.write_profile(
        "first.yaml",
        b"mode: rule\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );
    let second = sandbox.write_profile(
        "second.yaml",
        b"mode: global\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );

    sandbox
        .command()
        .args([
            "setup",
            first.to_str().expect("first profile path should be UTF-8"),
            "--name",
            "first",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();
    sandbox
        .command()
        .args([
            "profile",
            "add",
            second
                .to_str()
                .expect("second profile path should be UTF-8"),
            "--name",
            "second",
        ])
        .assert()
        .success();
    sandbox
        .command()
        .args(["profile", "activate", "second"])
        .assert()
        .success();

    let runtime: serde_yaml::Value = serde_yaml::from_slice(
        &std::fs::read(sandbox.home.join("runtime.yaml")).expect("read activated runtime"),
    )
    .expect("activated runtime should be YAML");
    assert_eq!(runtime["mode"], "global");

    let mut doctor = sandbox.command();
    doctor.args(["--output", "json", "core", "doctor"]);
    let report = successful_json(doctor);
    assert_eq!(report["ok"], true);
    assert_eq!(report["configuration"]["valid"], true);
    assert_eq!(report["supervisor"]["running"], false);

    let trace = std::fs::read_to_string(&sandbox.trace).expect("read fake core trace");
    assert!(trace.lines().any(|line| line.starts_with("-t -d ")));
}

#[cfg(unix)]
#[test]
fn stopped_core_removal_preserves_configuration_profiles_and_secret() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let profile = sandbox.write_profile(
        "source.yaml",
        b"mode: rule\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );

    sandbox
        .command()
        .args([
            "setup",
            profile.to_str().expect("profile path should be UTF-8"),
            "--name",
            "local",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();

    sandbox
        .command()
        .args(["--output", "json", "core", "remove", "--all"])
        .assert()
        .success();

    assert!(!sandbox.home.join("core-current.json").exists());
    assert!(!sandbox.home.join("cores").exists());
    assert!(sandbox.home.join("config.yaml").is_file());
    assert!(sandbox.home.join("controller.secret").is_file());
    assert!(sandbox.home.join("profiles.json").is_file());
    assert!(sandbox.home.join("profiles").is_dir());

    sandbox
        .command()
        .args(["core", "verify"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no managed core is installed"));
}

#[cfg(unix)]
#[test]
fn failed_setup_rerun_restores_the_previous_core_selection() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = Sandbox::new();
    let first_core = sandbox.fake_core();
    let second_core = sandbox.root.join("fake-mihomo-second");
    let second_script = std::fs::read_to_string(&first_core)
        .expect("read first fake core")
        .replace("v9.9.9", "v9.9.8");
    std::fs::write(&second_core, second_script).expect("write second fake core");
    std::fs::set_permissions(&second_core, std::fs::Permissions::from_mode(0o700))
        .expect("make second fake core executable");

    sandbox
        .command()
        .args([
            "setup",
            "--from",
            first_core
                .to_str()
                .expect("first core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();
    let mut first_path = sandbox.command();
    first_path.args(["--output", "json", "core", "path"]);
    let first_path = successful_json(first_path);

    let invalid = sandbox.write_profile("invalid.yaml", b"- not-a-mapping\n");
    sandbox
        .command()
        .args([
            "setup",
            invalid.to_str().expect("profile path should be UTF-8"),
            "--name",
            "invalid",
            "--from",
            second_core
                .to_str()
                .expect("second core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .failure();

    let mut selected = sandbox.command();
    selected.args(["--output", "json", "core", "path"]);
    assert_eq!(successful_json(selected), first_path);
}

#[cfg(unix)]
#[test]
fn relative_home_materializes_absolute_controller_socket() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let profile = sandbox.write_profile(
        "source.yaml",
        b"mode: rule\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );

    let mut setup = sandbox.command();
    setup
        .current_dir(&sandbox.root)
        .env_remove("HSALC_HOME")
        .args([
            "--home",
            "./rel-home",
            "setup",
            profile.to_str().expect("profile path should be UTF-8"),
            "--name",
            "local",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();

    let runtime: serde_yaml::Value = serde_yaml::from_slice(
        &std::fs::read(sandbox.root.join("rel-home/runtime.yaml"))
            .expect("read runtime config from relative home"),
    )
    .expect("runtime config should be YAML");
    let socket = runtime["external-controller-unix"]
        .as_str()
        .expect("runtime should define external-controller-unix");
    let socket_path = PathBuf::from(socket);
    assert!(
        socket_path.is_absolute(),
        "external-controller-unix should be absolute: {socket}"
    );
    assert!(socket_path.ends_with("rel-home/runtime/mihomo.sock"));
}

#[cfg(unix)]
#[test]
fn profile_remove_force_initializes_default_config_when_absent() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let profile = sandbox.write_profile(
        "only.yaml",
        b"mode: global\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );

    sandbox
        .command()
        .args([
            "core",
            "install",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
        ])
        .assert()
        .success();
    sandbox
        .command()
        .args([
            "profile",
            "add",
            profile.to_str().expect("profile path should be UTF-8"),
            "--name",
            "only",
            "--activate",
        ])
        .assert()
        .success();
    std::fs::remove_file(sandbox.home.join("config.yaml"))
        .expect("remove default config before forced removal");
    assert!(!sandbox.home.join("config.yaml").exists());

    sandbox
        .command()
        .args(["profile", "remove", "only", "--force"])
        .assert()
        .success();
    assert!(sandbox.home.join("config.yaml").is_file());
    assert!(sandbox.home.join("runtime.yaml").is_file());
}

#[cfg(unix)]
#[test]
fn profile_data_dir_overrides_home_store() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let other_store = sandbox.root.join("other-store");
    let profile = sandbox.write_profile(
        "other.yaml",
        b"mode: rule\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );

    sandbox
        .command()
        .args([
            "setup",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();

    sandbox
        .command()
        .args([
            "profile",
            "--data-dir",
            other_store
                .to_str()
                .expect("other store path should be UTF-8"),
            "add",
            profile.to_str().expect("profile path should be UTF-8"),
            "--name",
            "other",
        ])
        .assert()
        .success();
    assert!(other_store.join("profiles.json").is_file());
    assert!(!sandbox.home.join("profiles.json").exists());
}

#[cfg(unix)]
fn spawn_single_unix_http_server(
    socket_path: &std::path::Path,
    response: String,
) -> (
    tokio::sync::oneshot::Receiver<String>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent).expect("create socket parent");
    }
    let _ = std::fs::remove_file(socket_path);
    let listener = tokio::net::UnixListener::bind(socket_path).expect("bind unix socket");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept unix connection");
        let mut request = Vec::new();
        let mut buf = [0_u8; 4096];
        loop {
            let read = stream.read(&mut buf).await.expect("read request");
            if read == 0 {
                break;
            }
            request.extend_from_slice(&buf[..read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }
        let _ = tx.send(String::from_utf8_lossy(&request).into_owned());
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write response");
        let _ = stream.shutdown().await;
    });
    (rx, handle)
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn external_unix_socket_does_not_leak_managed_secret_or_misclassify() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    sandbox
        .command()
        .args([
            "setup",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();
    let managed_secret = std::fs::read_to_string(sandbox.home.join("controller.secret"))
        .expect("read managed secret")
        .trim()
        .to_owned();

    let external_socket = sandbox.root.join("external.sock");
    let (request_rx, server) = spawn_single_unix_http_server(
        &external_socket,
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 15\r\nConnection: close\r\n\r\n{\"status\":\"ok\"}".to_owned(),
    );

    let mut command = sandbox.command();
    command.args([
        "--unix-socket",
        external_socket
            .to_str()
            .expect("external socket path should be UTF-8"),
        "restart",
    ]);
    let output = tokio::task::spawn_blocking(move || command.output().expect("run restart"))
        .await
        .expect("join command");
    assert!(
        output.status.success(),
        "external unix socket restart failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.await.expect("server finished");
    let raw_request = request_rx.await.expect("captured request");
    assert!(raw_request.starts_with("POST /restart "));
    assert!(
        !raw_request.contains(&managed_secret),
        "managed secret leaked to external unix socket: {raw_request}"
    );
    assert!(
        !raw_request.to_ascii_lowercase().contains("authorization:"),
        "unexpected Authorization header sent to external socket: {raw_request}"
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_env_prefers_live_controller_ports_over_stale_runtime_yaml() {
    let sandbox = Sandbox::new();
    let fake_core = sandbox.fake_core();
    let profile = sandbox.write_profile(
        "ports.yaml",
        b"mode: rule\nmixed-port: 7890\nproxies: []\nproxy-groups: []\nrules:\n  - MATCH,DIRECT\n",
    );
    sandbox
        .command()
        .args([
            "setup",
            profile.to_str().expect("profile path should be UTF-8"),
            "--name",
            "ports",
            "--from",
            fake_core.to_str().expect("fake core path should be UTF-8"),
            "--no-autostart",
            "--no-start",
        ])
        .assert()
        .success();
    let managed_secret = std::fs::read_to_string(sandbox.home.join("controller.secret"))
        .expect("read managed secret")
        .trim()
        .to_owned();

    let managed_socket = sandbox.home.join("runtime/mihomo.sock");
    let body = r#"{"mixed-port":9123}"#;
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let (request_rx, server) = spawn_single_unix_http_server(&managed_socket, response);

    let mut command = sandbox.command();
    command.args(["network", "proxy-env", "--shell", "bash"]);
    let output = tokio::task::spawn_blocking(move || command.output().expect("run proxy-env"))
        .await
        .expect("join proxy-env");
    assert!(
        output.status.success(),
        "proxy-env failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    server.await.expect("server finished");
    let raw_request = request_rx.await.expect("captured request");
    assert!(raw_request.contains(&format!("Bearer {managed_secret}")));
    let stdout = String::from_utf8(output.stdout).expect("stdout UTF-8");
    assert!(stdout.contains("http://127.0.0.1:9123"), "stdout: {stdout}");
    assert!(!stdout.contains("7890"), "stdout: {stdout}");
}
