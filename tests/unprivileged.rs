//! Cross-platform standard-account (unprivileged) contract tests.
//!
//! Run exclusively through `scripts/ci/run-unix-unprivileged.sh` or
//! `scripts/ci/run-windows-unprivileged.ps1` with `HOOKD_UNPRIV_*` set.

#[cfg(all(windows, target_env = "msvc", feature = "legacy-windows"))]
#[path = "../src/win7_ole32_thunk.rs"]
mod win7_ole32_thunk;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use bytes::Bytes;
use http::header::{self, HeaderMap};
use http::{Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use mcp_hookd::config::{Config, IngestConfig, IngestEventConfig};
use mcp_hookd::outbound::{DnsResolver, OutboundClient, SafeHttpsConnector};
use mcp_hookd::schema::build_filter_input_schema;
use mcp_hookd::server::start_server;
use mcp_hookd::store::{PersistedState, StateStore};
use mcp_hookd::types::{PROTOCOL_VERSION_MODERN, Profile, QuotaConfig, SecretString};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Mutex as AsyncMutex;
use tokio_rustls::TlsAcceptor;

fn require_env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| {
        panic!("missing required environment variable {name}; run via the unprivileged CI launcher")
    })
}

fn require_path_env(name: &str) -> PathBuf {
    PathBuf::from(require_env(name))
}

fn free_loopback_addr() -> SocketAddr {
    let listener = StdTcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr")
}

struct ServerChild(Child);

impl ServerChild {
    fn start(bin: &Path, config: &Path) -> Self {
        Self(
            Command::new(bin)
                .args(["serve", "-c"])
                .arg(config)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn mcp-hookd serve"),
        )
    }
}

impl Drop for ServerChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn assert_entries(dir: &Path, expected: &[&str]) {
    let mut actual = fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("list fixture directory {}: {err}", dir.display()))
        .map(|entry| entry.expect("read fixture entry").file_name())
        .collect::<Vec<_>>();
    actual.sort();
    assert_eq!(actual, expected, "unexpected files in {}", dir.display());
}

fn test_whsec(byte: u8) -> String {
    format!("whsec_{}", BASE64_STD.encode([byte; 32]))
}

#[derive(Clone, Debug)]
struct CapturedCallback {
    body: Bytes,
}

struct MockTlsCallbackServer {
    addr: SocketAddr,
    roots: RootCertStore,
    requests: Arc<AsyncMutex<Vec<CapturedCallback>>>,
    _task: tokio::task::JoinHandle<()>,
}

impl MockTlsCallbackServer {
    async fn start() -> Self {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
        let cert_der: CertificateDer<'static> = ck.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));

        let mut roots = RootCertStore::empty();
        roots.add(cert_der.clone()).unwrap();

        let server_cfg =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let requests = Arc::new(AsyncMutex::new(Vec::new()));
        let reqs_bg = Arc::clone(&requests);

        let task = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let reqs_conn = Arc::clone(&reqs_bg);
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let reqs_req = Arc::clone(&reqs_conn);
                        async move {
                            let body = req.into_body().collect().await.unwrap().to_bytes();
                            reqs_req
                                .lock()
                                .await
                                .push(CapturedCallback { body: body.clone() });
                            let parsed: Value =
                                serde_json::from_slice(&body).unwrap_or(Value::Null);
                            let resp_body = if parsed.get("type").and_then(Value::as_str)
                                == Some("verification")
                            {
                                let ch = parsed
                                    .get("challenge")
                                    .and_then(Value::as_str)
                                    .unwrap_or("");
                                serde_json::to_vec(&json!({ "challenge": ch })).unwrap()
                            } else {
                                b"{}".to_vec()
                            };
                            Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "application/json")
                                    .body(Full::new(Bytes::from(resp_body)))
                                    .unwrap(),
                            )
                        }
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        Self {
            addr,
            roots,
            requests,
            _task: task,
        }
    }

    fn url(&self) -> String {
        format!("https://localhost:{}/hook", self.addr.port())
    }
}

async fn send_http(
    client: &Client<HttpConnector, Full<Bytes>>,
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> (StatusCode, HeaderMap, Bytes) {
    let mut builder = Request::builder().method(method).uri(url);
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let resp_headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, resp_headers, bytes)
}

#[test]
fn identity_is_unprivileged() {
    let expect_user = require_env("HOOKD_UNPRIV_USER");
    assert_eq!(expect_user, require_env("HOOKD_UNPRIV_EXPECT_USER"));
    #[cfg(unix)]
    {
        let euid = unsafe { libc::geteuid() };
        let uid = unsafe { libc::getuid() };
        let egid = unsafe { libc::getegid() };
        let expected_uid: libc::uid_t = require_env("HOOKD_UNPRIV_UID").parse().unwrap();
        assert_eq!(uid, expected_uid);
        assert_eq!(euid, expected_uid);
        assert_ne!(euid, 0, "must not run with euid 0");
        assert_ne!(uid, 0, "must not run with uid 0");
        assert_ne!(egid, 0, "must not run with egid 0");
        let output = Command::new("id").arg("-un").output().expect("run id -un");
        assert!(output.status.success(), "id -un failed");
        let actual_user = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        assert_eq!(actual_user, expect_user, "unexpected Unix user");
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        let mut token = std::ptr::null_mut();
        // SAFETY: OpenProcessToken writes one owned handle on success.
        assert_ne!(
            unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) },
            0
        );
        let token = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut size = 0;
        // SAFETY: token stays open, and the output buffer matches TokenElevation.
        let ok = unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&raw mut elevation).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut size,
            )
        };
        assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
        assert_eq!(elevation.TokenIsElevated, 0);
        let whoami = |flag| {
            let out = Command::new("whoami.exe")
                .args([flag, "/fo", "csv", "/nh"])
                .output()
                .unwrap();
            assert!(out.status.success(), "whoami {flag} failed");
            String::from_utf8_lossy(&out.stdout).to_lowercase()
        };
        let user = whoami("/user");
        let sid = require_env("HOOKD_UNPRIV_SID");
        assert_ne!(sid, "S-1-5-18");
        assert!(
            user.trim()
                .ends_with(&format!("\\{expect_user}\",\"{sid}\"").to_lowercase()),
            "{user}"
        );
        let groups = whoami("/groups");
        assert!(groups.contains("\"s-1-"), "missing group SIDs");
        assert!(
            !groups.contains("\"s-1-5-32-544\""),
            "Administrators group present, including deny-only"
        );
        assert!(
            !groups.contains("\"s-1-16-12288\""),
            "High mandatory integrity level"
        );
    }
}

#[cfg(windows)]
fn assert_protected_acl(dir: &Path, file: &Path) {
    let ps = require_path_env("SystemRoot").join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let result = Command::new(ps)
        .env("STATE_DIR", dir)
        .env("STATE_FILE", file)
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"
            $ErrorActionPreference = 'Stop'
            $sidType = [System.Security.Principal.SecurityIdentifier]
            $userSid = $env:HOOKD_UNPRIV_SID
            $expected = @($userSid, 'S-1-5-18', 'S-1-5-32-544')
            foreach ($path in @($env:STATE_DIR, $env:STATE_FILE)) {
                $acl = Get-Acl -Path $path
                if (-not $acl.AreAccessRulesProtected -or $acl.GetOwner($sidType).Value -ne $userSid) {
                    throw "Unexpected owner or unprotected DACL on $path"
                }
                $rules = $acl.GetAccessRules($true, $true, $sidType)
                foreach ($rule in $rules) {
                    $inherit = [int]$rule.InheritanceFlags
                    $propagation = [int]$rule.PropagationFlags
                    if (($expected -notcontains $rule.IdentityReference.Value) -or $rule.IsInherited -or
                        ($rule.AccessControlType -ne 'Allow') -or
                        (@(0x1f01ff, 0x10000000) -notcontains [int]$rule.FileSystemRights) -or
                        (@(0, 3) -notcontains $inherit) -or (@(0, 2) -notcontains $propagation) -or
                        ($inherit -eq 0 -and $propagation -ne 0)) {
                        throw "Unexpected access rule on $path $($acl.Sddl)"
                    }
                }
                # NTFS can split GenericAll into direct FullControl and an inherit-only rule.
                foreach ($sid in $expected) {
                    $grants = @($rules | Where-Object { $_.IdentityReference.Value -eq $sid })
                    $direct = @($grants | Where-Object { [int]$_.PropagationFlags -eq 0 })
                    $children = @($grants | Where-Object { [int]$_.InheritanceFlags -eq 3 })
                    if (($direct.Count -ne 1) -or ($children.Count -ne [int]($path -eq $env:STATE_DIR))) {
                        throw "Unexpected access for $sid on $path $($acl.Sddl)"
                    }
                }
            }
            Write-Output 'verified state ACLs'
        "#])
        .output().expect("inspect existing ACLs");
    assert!(
        result.status.success()
            && String::from_utf8_lossy(&result.stdout).trim() == "verified state ACLs",
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}

#[tokio::test]
async fn ordinary_lifecycle() {
    let bin = require_path_env("HOOKD_UNPRIV_BIN");
    let work_dir = require_path_env("HOOKD_UNPRIV_WORK_DIR");

    let run_dir = work_dir.join("lifecycle");
    let state_dir = run_dir.join("state");
    fs::create_dir_all(&state_dir).expect("create state dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755))
            .expect("set initial permissive 0755 mode");
    }

    let state_path = state_dir.join("subscriptions.json");
    let listen_addr = free_loopback_addr();
    let inbound_token = "inbound-unpriv-secret-0123456789";
    let ingest_token = "ingest-unpriv-secret-0123456789";

    let cfg_json = json!({
        "listen": listen_addr.to_string(),
        "state_path": state_path,
        "profile": "sep3415",
        "inbound_tokens": [inbound_token],
        "ingest": {
            "tokens": [ingest_token],
            "events": [
                {
                    "name": "ci.unpriv",
                    "description": "Unprivileged contract event.",
                    "filter_fields": ["repo"],
                    "payload_schema": {
                        "type": "object",
                        "properties": { "repo": { "type": "string" } },
                        "required": ["repo"],
                        "additionalProperties": false
                    }
                }
            ]
        }
    });
    let cfg_path = run_dir.join("hookd.json");
    fs::write(&cfg_path, serde_json::to_vec_pretty(&cfg_json).unwrap()).expect("write config");

    // 1. CLI check
    let check_out = Command::new(&bin)
        .args(["check", "-c"])
        .arg(&cfg_path)
        .output()
        .expect("run mcp-hookd check");
    assert!(
        check_out.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 2. CLI serve + /healthz + emit
    let serve_child = ServerChild::start(&bin, &cfg_path);

    let client = Client::builder(TokioExecutor::new()).build(HttpConnector::new());
    let base_url = format!("http://{listen_addr}");
    let health_deadline = Instant::now() + Duration::from_secs(10);
    let mut healthy = false;
    while Instant::now() < health_deadline {
        if let Ok(resp) = client
            .request(
                Request::builder()
                    .method(Method::GET)
                    .uri(format!("{base_url}/healthz"))
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            && resp.status() == StatusCode::OK
        {
            healthy = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(healthy, "mcp-hookd serve did not become healthy");

    let mut emit_child = Command::new(&bin)
        .args([
            "emit",
            "--url",
            &format!("{base_url}/v1/events"),
            "--name",
            "ci.unpriv",
        ])
        .env("HOOKD_PRODUCER_TOKEN", ingest_token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-hookd emit");
    emit_child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(br#"{"data":{"repo":"org/unpriv"}}"#)
        .expect("write event stdin");
    let emit_out = emit_child.wait_with_output().expect("wait emit");
    assert!(
        emit_out.status.success(),
        "emit failed: {}",
        String::from_utf8_lossy(&emit_out.stderr)
    );

    drop(serve_child);

    // Verify parent dir was auto-tightened 0755 -> 0700 and state file -> 0600 on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = fs::metadata(&state_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&state_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            dir_mode, 0o700,
            "state dir should tighten from 0755 to 0700"
        );
        assert_eq!(file_mode, 0o600, "state file should be 0600");
    }
    #[cfg(windows)]
    assert_protected_acl(&state_dir, &state_path);

    // 3. In-process subscribe / verify / emit end-to-end against loopback TLS mock callback.
    let mock_cb = MockTlsCallbackServer::start().await;
    let cb_addr = mock_cb.addr;
    let resolver: DnsResolver = Arc::new(move |host, port| {
        let addr = SocketAddr::new(cb_addr.ip(), port);
        assert_eq!(host, "localhost");
        Box::pin(async move { Ok(vec![addr]) })
    });
    let connector =
        SafeHttpsConnector::with_roots_and_resolver(mock_cb.roots.clone(), true, resolver)
            .expect("loopback TLS connector");
    let outbound = OutboundClient::from_connector(connector, true, Duration::from_secs(60));
    let e2e_state_path = run_dir.join("e2e-state").join("subscriptions.json");
    let e2e_listen = free_loopback_addr();
    let payload_schema = json!({
        "type": "object",
        "properties": { "repo": { "type": "string" } },
        "required": ["repo"],
        "additionalProperties": false
    });
    let filter_fields = vec!["repo".to_owned()];
    let input_schema = build_filter_input_schema(&payload_schema, &filter_fields)
        .expect("build filter input schema");
    let e2e_cfg = Config {
        listen: e2e_listen,
        resource_path: "/mcp".to_owned(),
        state_path: e2e_state_path,
        profile: Profile::Sep3415,
        inbound_tokens: vec![SecretString::new(inbound_token.to_owned())],
        allowed_origins: Vec::new(),
        max_ttl_secs: 3600,
        auth_context: None,
        upstream: None,
        ingest: Some(IngestConfig {
            tokens: vec![SecretString::new(ingest_token.to_owned())],
            events: vec![IngestEventConfig {
                name: "ci.unpriv".to_owned(),
                description: "Unprivileged contract event.".to_owned(),
                filter_fields,
                payload_schema,
                input_schema,
            }],
        }),
    };
    let quotas = QuotaConfig {
        allow_loopback_callbacks: true,
        ..Default::default()
    };
    let server = start_server(e2e_cfg, quotas, Some(outbound))
        .await
        .expect("start e2e server");
    let e2e_url = format!("http://{}", server.local_addr());

    let sub_payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "events/subscribe",
        "params": {
            "name": "ci.unpriv",
            "arguments": { "repo": "org/unpriv" },
            "delivery": {
                "mode": "webhook",
                "url": mock_cb.url(),
                "secret": test_whsec(7)
            },
            "_meta": {
                "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION_MODERN,
                "io.modelcontextprotocol/clientCapabilities": {
                    "extensions": { "io.modelcontextprotocol/events": {} }
                }
            }
        }
    });
    let auth = format!("Bearer {inbound_token}");
    let (status, _, bytes) = send_http(
        &client,
        Method::POST,
        &format!("{e2e_url}/mcp"),
        &[
            ("authorization", &auth),
            ("content-type", "application/json"),
            ("accept", "application/json, text/event-stream"),
            ("mcp-protocol-version", PROTOCOL_VERSION_MODERN),
            ("mcp-method", "events/subscribe"),
        ],
        Bytes::from(serde_json::to_vec(&sub_payload).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "subscribe failed: {bytes:?}");
    let sub_val: Value = serde_json::from_slice(&bytes).expect("parse subscribe response");
    assert_eq!(
        sub_val["result"]["resultType"], "complete",
        "subscribe JSON-RPC error: {sub_val}"
    );

    let ingest_auth = format!("Bearer {ingest_token}");
    let (ing_status, _, ing_bytes) = send_http(
        &client,
        Method::POST,
        &format!("{e2e_url}/v1/events"),
        &[
            ("authorization", &ingest_auth),
            ("content-type", "application/json"),
        ],
        Bytes::from_static(
            br#"{"eventId":"evt_unpriv_1","name":"ci.unpriv","data":{"repo":"org/unpriv"}}"#,
        ),
    )
    .await;
    assert_eq!(ing_status, StatusCode::OK, "ingest failed: {ing_bytes:?}");
    let ing_val: Value = serde_json::from_slice(&ing_bytes).expect("parse ingest response");
    assert_eq!(ing_val["matched"], 1, "expected 1 matched sub: {ing_val}");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut delivered = false;
    while Instant::now() < deadline {
        let reqs = mock_cb.requests.lock().await;
        if reqs
            .iter()
            .any(|r| String::from_utf8_lossy(&r.body).contains("evt_unpriv_1"))
        {
            delivered = true;
            break;
        }
        drop(reqs);
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        delivered,
        "expected webhook delivery containing evt_unpriv_1"
    );
    server.shutdown().await.expect("shutdown e2e server");
}

#[test]
fn permission_denied_and_no_residue() {
    let bin = require_path_env("HOOKD_UNPRIV_BIN");
    let work_dir = require_path_env("HOOKD_UNPRIV_WORK_DIR");
    let foreign_file = require_path_env("HOOKD_UNPRIV_FOREIGN_FILE");
    let ro_dir = require_path_env("HOOKD_UNPRIV_RO_DIR");
    let sticky_dir = require_path_env("HOOKD_UNPRIV_STICKY_DIR");

    let ro_sentinel = ro_dir.join("sentinel.txt");
    let ro_before = fs::read(&ro_sentinel).expect("read ro sentinel before");

    // Reject foreign file, read-only dir, and sticky / denied dir.
    assert!(
        StateStore::open(foreign_file.clone()).is_err(),
        "foreign file must be rejected"
    );
    assert!(
        StateStore::open(ro_dir.join("state.json")).is_err(),
        "read-only dir must be rejected"
    );
    assert!(
        StateStore::open(sticky_dir.join("state.json")).is_err(),
        "sticky/denied dir must be rejected"
    );

    #[cfg(windows)]
    assert_eq!(
        fs::File::create(sticky_dir.join("state.json"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied,
    );

    let empty = serde_json::to_vec(&PersistedState::empty()).unwrap();
    #[cfg(unix)]
    let sym_link = {
        let dir = work_dir.join("sym-test");
        fs::create_dir(&dir).unwrap();
        let real = dir.join("real.json");
        fs::write(&real, &empty).unwrap();
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(real, &link).unwrap();
        link
    };
    #[cfg(windows)]
    let sym_link = require_path_env("HOOKD_UNPRIV_SYMLINK_FILE");
    let sym_dir = sym_link.parent().unwrap();
    let sym_real = sym_dir.join("real.json");
    assert!(fs::symlink_metadata(&sym_link).unwrap().is_symlink());
    assert_eq!(fs::read(&sym_link).unwrap(), empty);
    assert_eq!(
        StateStore::open(sym_real.clone()).unwrap().1,
        PersistedState::empty()
    );
    let err = StateStore::open(sym_link.clone()).unwrap_err();
    assert!(
        err.ends_with("must not be a symbolic link")
            || err.ends_with("must not be a reparse point"),
        "{err}"
    );
    assert_eq!(fs::read(&sym_real).unwrap(), empty);
    assert!(fs::symlink_metadata(&sym_link).unwrap().is_symlink());

    // Reject multi-hardlink target inside work_dir.
    let hl_dir = work_dir.join("hl-test");
    fs::create_dir_all(&hl_dir).expect("create hl-test dir");
    let hl_a = hl_dir.join("a.json");
    let hl_b = hl_dir.join("b.json");
    fs::write(&hl_a, &empty).expect("write hardlink source");
    fs::hard_link(&hl_a, &hl_b).expect("create hard link");
    let err = StateStore::open(hl_a.clone()).unwrap_err();
    assert!(err.ends_with("must not have multiple hard links"), "{err}");
    assert_eq!(fs::read(&hl_a).unwrap(), empty);
    assert_eq!(fs::read(&hl_b).unwrap(), empty);

    // Verify CLI serve fails closed on foreign_file.
    let bad_cfg = work_dir.join("bad-hookd.json");
    let bad_json = json!({
        "listen": free_loopback_addr().to_string(),
        "state_path": foreign_file,
        "profile": "sep3415",
        "inbound_tokens": ["inbound-unpriv-secret-0123456789"],
        "ingest": {
            "tokens": ["ingest-unpriv-secret-0123456789"],
            "events": [{
                "name": "ci.unpriv",
                "description": "Test event.",
                "payload_schema": { "type": "object" }
            }]
        }
    });
    fs::write(&bad_cfg, serde_json::to_vec(&bad_json).unwrap()).expect("write bad cfg");
    let mut child = ServerChild::start(&bin, &bad_cfg);
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = child.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "serve did not reject foreign state_path"
        );
        std::thread::sleep(Duration::from_millis(25));
    };
    let mut error = String::new();
    child
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut error)
        .unwrap();
    assert_eq!(status.code(), Some(1), "{error}");
    assert!(
        error.contains("serve failed to start:")
            && error.contains(&foreign_file.parent().unwrap().display().to_string()),
        "{error}"
    );

    // Sentinel unchanged and zero .tmp.* residue.
    assert_eq!(
        fs::read(&ro_sentinel).expect("read ro sentinel after"),
        ro_before,
        "ro sentinel must remain unchanged"
    );
    assert_entries(sym_dir, &["link.json", "real.json"]);
    assert_entries(&hl_dir, &["a.json", "b.json"]);
    assert_entries(&ro_dir, &["sentinel.txt"]);
    assert_entries(&sticky_dir, &[]);
    assert_entries(foreign_file.parent().unwrap(), &["state.json"]);
}

#[test]
fn tls_ca_discovery_works_unprivileged() {
    #[cfg(unix)]
    {
        if let Ok(expected) = std::env::var("HOOKD_TEST_ROOT_DER") {
            let certs = rustls_native_certs::load_native_certs().certs;
            assert_eq!(certs.len(), 1);
            assert_eq!(BASE64_STD.encode(&certs[0]), expected);
            SafeHttpsConnector::new(false).expect("initialize connector with test CA");
            return;
        }
        let ck = rcgen::generate_simple_self_signed(vec!["ca.test".to_owned()]).unwrap();
        let pem = require_path_env("HOOKD_UNPRIV_WORK_DIR").join("unpriv-test-ca.pem");
        fs::write(&pem, ck.cert.pem()).unwrap();
        let result = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "tls_ca_discovery_works_unprivileged"])
            .env("SSL_CERT_FILE", pem)
            .env_remove("SSL_CERT_DIR")
            .env("HOOKD_TEST_ROOT_DER", BASE64_STD.encode(ck.cert.der()))
            .output()
            .unwrap();
        let log = String::from_utf8_lossy(&result.stdout);
        assert!(
            result.status.success()
                && log.contains("test result: ok. 1 passed; 0 failed; 0 ignored;"),
            "{log}\n{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    #[cfg(windows)]
    {
        assert!(std::env::var_os("SSL_CERT_FILE").is_none());
        assert!(std::env::var_os("SSL_CERT_DIR").is_none());
        SafeHttpsConnector::new(false).expect("initialize connector with Windows system roots");
    }
}
