use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    thread,
    time::Duration,
};

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::{Value, json};
use tempfile::tempdir;
use wiremock::matchers::{bearer_token, body_json, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn hsalc() -> Command {
    assert_cmd::cargo::cargo_bin_cmd!("hsalc")
}

fn controller_command(controller: &str) -> Command {
    let mut command = hsalc();
    command
        .arg("--controller")
        .arg(controller)
        .arg("--output")
        .arg("json");
    command
}

fn successful_json(mut command: Command) -> Value {
    let stdout = command.assert().success().get_output().stdout.clone();
    serde_json::from_slice(&stdout).expect("command stdout should be JSON")
}

#[test]
fn root_and_profile_help_expose_direct_subcommands() {
    hsalc()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Usage: hsalc [OPTIONS] <COMMAND>"))
        .stdout(predicate::str::contains("  profile"));

    hsalc()
        .args(["profile", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Usage: hsalc profile [OPTIONS] <COMMAND>",
        ))
        .stdout(predicate::str::contains("  add"));

    hsalc()
        .args(["profile", "add", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Usage: hsalc profile add [OPTIONS] <SOURCE>",
        ));
}

#[test]
fn nested_help_pages_have_no_argument_id_conflicts() {
    for command in [
        &["proxy", "delay", "--help"][..],
        &["group", "delay", "--help"],
        &["provider", "proxy", "delay", "--help"],
        &["connection", "watch", "--help"],
        &["config", "patch", "--help"],
        &["network", "tun", "enable", "--help"],
        &["network", "system-proxy", "enable", "--help"],
        &["network", "proxy-env", "--help"],
        &["profile", "add", "--help"],
        &["update", "core", "--help"],
        &["api", "--help"],
    ] {
        hsalc().args(command).assert().success();
    }
}

#[test]
fn proxy_environment_commands_do_not_require_a_desktop_backend() {
    hsalc()
        .args([
            "network",
            "proxy-env",
            "--shell",
            "bash",
            "--http-port",
            "7890",
            "--socks-port",
            "7891",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "export http_proxy='http://127.0.0.1:7890'",
        ))
        .stdout(predicate::str::contains(
            "export all_proxy='socks5://127.0.0.1:7891'",
        ));

    hsalc()
        .args(["network", "proxy-env", "--shell", "zsh", "--unset"])
        .assert()
        .success()
        .stdout(predicate::str::contains("unset http_proxy"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn secret_is_sent_as_bearer_authorization() {
    let server = MockServer::start().await;
    let response = json!({"premium": false, "version": "v1.19.0"});
    Mock::given(method("GET"))
        .and(path("/version"))
        .and(bearer_token("controller-secret"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args(["--secret", "controller-secret", "version"]);
    assert_eq!(successful_json(command), response);
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_selection_encodes_the_group_and_formats_a_204_response() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/proxies/Work%20%2F%20Auto"))
        .and(body_json(json!({"name": "Tokyo #1"})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args(["proxy", "select", "Work / Auto", "Tokyo #1"]);
    assert_eq!(
        successful_json(command),
        json!({
            "action": "proxy.select",
            "details": {"group": "Work / Auto", "node": "Tokyo #1"},
            "ok": true
        })
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_patch_expands_dotted_assignments() {
    let server = MockServer::start().await;
    let patch = json!({
        "ipv6": false,
        "tun": {"enable": true, "stack": "system"}
    });
    Mock::given(method("PATCH"))
        .and(path("/configs"))
        .and(body_json(&patch))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args([
        "config",
        "patch",
        "--set",
        "tun.enable=true",
        "tun.stack=system",
        "ipv6=false",
    ]);
    assert_eq!(
        successful_json(command),
        json!({"action": "config.patch", "details": patch, "ok": true})
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_disable_sends_an_index_map() {
    let server = MockServer::start().await;
    let disabled = json!({"1": true, "3": true, "8": true});
    Mock::given(method("PATCH"))
        .and(path("/rules/disable"))
        .and(body_json(&disabled))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args(["rule", "disable", "1", "3", "8"]);
    assert_eq!(
        successful_json(command),
        json!({
            "action": "rules.disable",
            "details": {"count": 3, "indices": disabled},
            "ok": true
        })
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_query_sends_name_and_normalized_record_type() {
    let server = MockServer::start().await;
    let answer = json!({
        "Answer": [{"TTL": 60, "data": "2001:db8::1", "name": "example.test.", "type": 28}],
        "Status": 0
    });
    Mock::given(method("GET"))
        .and(path("/dns/query"))
        .and(query_param("name", "example.test"))
        .and(query_param("type", "AAAA"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&answer))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args(["dns", "query", "example.test", "--type", "aaaa"]);
    assert_eq!(successful_json(command), answer);
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_errors_include_status_endpoint_and_json_detail() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/version"))
        .respond_with(
            ResponseTemplate::new(401)
                .set_body_json(json!({"message": "invalid controller secret"})),
        )
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.arg("version");
    command.assert().failure().stderr(predicate::str::contains(
        "controller returned 401 Unauthorized for GET /version: invalid controller secret",
    ));
    server.verify().await;
}

#[test]
fn fragmented_stream_records_honor_count() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind stream server");
    let address = listener.local_addr().expect("read stream server address");
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().expect("accept stream request");
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set stream request timeout");

        let mut request = Vec::new();
        let mut buffer = [0_u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = socket.read(&mut buffer).expect("read stream request");
            assert_ne!(read, 0, "stream request ended before its headers");
            request.extend_from_slice(&buffer[..read]);
        }
        let request = String::from_utf8_lossy(&request);
        let request_line = request.lines().next().unwrap_or_default();
        assert!(
            matches!(
                request_line,
                "GET /traffic HTTP/1.1" | "GET /traffic? HTTP/1.1"
            ),
            "unexpected stream request: {request}"
        );

        socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .expect("write stream response headers");
        for fragment in [
            b"{\"up\":1".as_slice(),
            b",\"down\":2}\n{\"up\":".as_slice(),
            b"3,\"down\":4}\n".as_slice(),
        ] {
            write!(socket, "{:X}\r\n", fragment.len()).expect("write chunk size");
            socket.write_all(fragment).expect("write stream fragment");
            socket.write_all(b"\r\n").expect("finish stream chunk");
            socket.flush().expect("flush stream fragment");
            thread::sleep(Duration::from_millis(10));
        }
        let _ = socket.write_all(b"0\r\n\r\n");
    });

    let mut command = controller_command(&format!("http://{address}"));
    command.args(["traffic", "--count", "2"]);
    command
        .assert()
        .success()
        .stdout("{\"down\":2,\"up\":1}\n{\"down\":4,\"up\":3}\n");
    server.join().expect("stream server should finish");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profiles_can_be_added_listed_and_activated_from_hsalc_home() {
    let server = MockServer::start().await;
    let home = tempdir().expect("create profile home");
    let source = home.path().join("source.yaml");
    fs::write(&source, "mixed-port: 7890\nproxies: []\n").expect("write source profile");

    let mut add = controller_command(&server.uri());
    add.env("HSALC_HOME", home.path())
        .arg("profile")
        .arg("add")
        .arg(&source)
        .args(["--name", "Work"]);
    let added = successful_json(add);
    assert_eq!(added["action"], "profile.add");
    assert_eq!(added["details"]["name"], "Work");
    assert_eq!(added["details"]["active"], false);

    let mut list = controller_command(&server.uri());
    list.env("HSALC_HOME", home.path())
        .args(["profile", "list"]);
    let profiles = successful_json(list);
    assert_eq!(profiles.as_array().map(Vec::len), Some(1));
    assert_eq!(profiles[0]["name"], "Work");
    assert_eq!(profiles[0]["active"], false);

    let relative_file = added["details"]["file"]
        .as_str()
        .expect("added profile should report its file");
    let stored_path = home.path().join(relative_file);
    let stored_payload = fs::read_to_string(&stored_path).expect("read stored profile");
    Mock::given(method("PUT"))
        .and(path("/configs"))
        .and(query_param("force", "false"))
        .and(body_json(json!({"path": "", "payload": stored_payload})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut activate = controller_command(&server.uri());
    activate
        .env("HSALC_HOME", home.path())
        .args(["profile", "activate", "Work"]);
    let activated = successful_json(activate);
    assert_eq!(activated["action"], "profile.activate");
    assert_eq!(activated["details"]["name"], "Work");

    let mut list = controller_command(&server.uri());
    list.env("HSALC_HOME", home.path())
        .args(["profile", "list"]);
    let profiles = successful_json(list);
    assert_eq!(profiles[0]["active"], true);
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn provider_node_delay_encodes_segments_and_sends_healthcheck_query() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path(
            "/providers/proxies/My%20Provider/Node%2FOne/healthcheck",
        ))
        .and(query_param("url", "https://example.test/generate_204"))
        .and(query_param("timeout", "2500"))
        .and(query_param("expected", "200-299"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"delay": 41})))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args([
        "provider",
        "proxy",
        "delay",
        "My Provider",
        "Node/One",
        "--url",
        "https://example.test/generate_204",
        "--timeout",
        "2500",
        "--expected",
        "200-299",
    ]);
    assert_eq!(successful_json(command), json!({"delay": 41}));
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn core_update_sends_channel_force_and_reload_body() {
    let server = MockServer::start().await;
    let body = json!({"path": "/srv/mihomo/config.yaml", "payload": ""});
    Mock::given(method("POST"))
        .and(path("/upgrade"))
        .and(query_param("channel", "alpha"))
        .and(query_param("force", "true"))
        .and(body_json(&body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "ok"})))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args([
        "update",
        "core",
        "--channel",
        "alpha",
        "--force",
        "--path",
        "/srv/mihomo/config.yaml",
    ]);
    assert_eq!(
        successful_json(command),
        json!({
            "action": "update.core",
            "details": {
                "channel": "alpha",
                "force": true,
                "path": "/srv/mihomo/config.yaml",
                "payloadBytes": 0
            },
            "ok": true
        })
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn flushing_all_caches_calls_both_controller_routes() {
    let server = MockServer::start().await;
    for route in ["/cache/dns/flush", "/cache/fakeip/flush"] {
        Mock::given(method("POST"))
            .and(path(route))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&server)
            .await;
    }

    let mut command = controller_command(&server.uri());
    command.args(["cache", "flush", "all"]);
    assert_eq!(
        successful_json(command),
        json!({"action": "cache.flush", "details": {"target": "all"}, "ok": true})
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn storage_set_accepts_yaml_scalars_and_encodes_the_key() {
    let server = MockServer::start().await;
    Mock::given(method("PUT"))
        .and(path("/storage/automation%2Fenabled"))
        .and(body_json(json!(true)))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args(["storage", "set", "automation/enabled", "true"]);
    assert_eq!(
        successful_json(command),
        json!({
            "action": "storage.set",
            "details": {"key": "automation/enabled", "valueType": "boolean"},
            "ok": true
        })
    );
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn config_reload_does_not_echo_an_inline_secret() {
    let server = MockServer::start().await;
    let payload = "secret: TOPSECRET\nmode: rule\n";
    Mock::given(method("PUT"))
        .and(path("/configs"))
        .and(query_param("force", "false"))
        .and(body_json(json!({"path": "", "payload": payload})))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = controller_command(&server.uri());
    command.args(["config", "reload", "--payload", payload]);
    command
        .assert()
        .success()
        .stdout(predicate::str::contains("payloadBytes"))
        .stdout(predicate::str::contains("TOPSECRET").not());
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn binary_diagnostic_output_is_not_reformatted() {
    let server = MockServer::start().await;
    let report = vec![0, 159, 146, 150, b'\n', 255];
    Mock::given(method("GET"))
        .and(path("/debug/pprof/heap"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(report.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let mut command = hsalc();
    command
        .args(["--controller", &server.uri(), "debug", "pprof", "heap"])
        .assert()
        .success()
        .stdout(report);
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn diagnostic_file_replaces_its_destination_after_a_complete_download() {
    let server = MockServer::start().await;
    let report = b"binary-profile\0data".to_vec();
    Mock::given(method("GET"))
        .and(path("/debug/pprof/heap"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(report.clone()))
        .expect(1)
        .mount(&server)
        .await;
    let directory = tempdir().expect("create report directory");
    let destination = directory.path().join("heap.prof");
    fs::write(&destination, b"old report").expect("write old report");

    let mut command = controller_command(&server.uri());
    command
        .arg("debug")
        .arg("pprof")
        .arg("heap")
        .arg("--file")
        .arg(&destination)
        .assert()
        .success();
    assert_eq!(fs::read(&destination).expect("read report"), report);
    server.verify().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_download_errors_redact_the_source_url() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/TOPSECRET"))
        .respond_with(ResponseTemplate::new(500))
        .mount(&server)
        .await;
    let home = tempdir().expect("create profile home");
    let source = format!("{}/TOPSECRET?token=ALSOSECRET#fragment", server.uri());

    let mut command = hsalc();
    command
        .env("HSALC_HOME", home.path())
        .args(["profile", "add", &source, "--name", "private"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("TOPSECRET").not())
        .stderr(predicate::str::contains("ALSOSECRET").not())
        .stderr(predicate::str::contains("fragment").not());
}

#[test]
fn transport_errors_do_not_echo_query_secrets() {
    let mut command = hsalc();
    command
        .args([
            "--controller",
            "http://127.0.0.1:0",
            "api",
            "get",
            "/version",
            "--query",
            "token=TOPSECRET",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("TOPSECRET").not());
}
