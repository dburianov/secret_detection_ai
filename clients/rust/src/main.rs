// secret-scan — minimal CLI client for the AI Secret Detection service.
//
// *** UNTESTED REFERENCE IMPLEMENTATION ***
// This crate was written without a Rust toolchain available; it has never
// been compiled or run. It mirrors the behavior of the bash, python and Go
// clients in this repository. Verify with `cargo build --release` and a live
// smoke test before relying on it.
//
// Usage:
//   export SECRETSCAN_URL="https://secretscan.example.com"   # default: http://localhost:8000
//   export SECRETSCAN_TOKEN="<client token>"                 # required
//   export SECRETSCAN_CALLBACK_URL="https://ci.example/hook" # optional
//   export SECRETSCAN_CALLBACK_SECRET="<hmac secret>"        # optional
//
//   secret-scan push-file FILE [FILE...]
//   secret-scan push-folder DIR
//   secret-scan push-repo GIT_URL [--ref BRANCH] [--base-ref BASE]
//   secret-scan status JOB_ID
//   secret-scan version
//
// Exit codes: 0 = clean scan, 1 = blocking findings, 2 = error.
//
// CLI parsing is hand-rolled to avoid extra dependencies; flags must come
// after the subcommand (unlike the Go client).

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::process::exit;
use std::time::Duration;

const DEFAULT_URL: &str = "http://localhost:8000";
const EXCLUDED_DIRS: &[&str] = &[
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", "coverage", "vendor", ".terraform",
];

fn die(msg: String) -> ! {
    eprintln!("ERROR: {}", msg);
    exit(2);
}

fn env_or(name: &str, fallback: &str) -> String {
    env::var(name).unwrap_or_else(|_| fallback.to_string())
}

fn usage() -> ! {
    eprintln!(
        "Usage: secret-scan <command> [args]\n\n\
         Commands:\n\
         \x20 push-file FILE [FILE...]        upload files for scanning\n\
         \x20 push-folder DIR                 archive and upload a folder\n\
         \x20 push-repo GIT_URL [--ref B] [--base-ref BASE]\n\
         \x20 status JOB_ID                   fetch a job's status/report\n\
         \x20 version                         print client version\n\n\
         Exit codes: 0 clean, 1 blocking findings, 2 error."
    );
    exit(2)
}

fn request(client: &reqwest::blocking::Client, method: &str, url: &str, token: &str,
           body: Option<Vec<u8>>, content_type: Option<&str>) -> Result<Vec<u8>, String> {
    let mut req = client.request(method.parse().unwrap(), url)
        .header("Authorization", format!("Bearer {}", token))
        .header("User-Agent", format!("secret-scan-client/{} (rust, untested)", env!("CARGO_PKG_VERSION")));
    if let Some(ct) = content_type {
        req = req.header("Content-Type", ct);
    }
    if let Some(b) = body {
        req = req.body(b);
    }
    let resp = req.send().map_err(|e| format!("{} {}: {}", method, url, e))?;
    let status = resp.status();
    let bytes = resp.bytes().map_err(|e| e.to_string())?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes);
        return Err(format!("HTTP {} from {}: {}", status.as_u16(), url,
                           &text.chars().take(500).collect::<String>()));
    }
    Ok(bytes.to_vec())
}

fn options_json(excludes: &[String], extra_prompt: &str) -> Option<String> {
    if excludes.is_empty() && extra_prompt.is_empty() {
        return None;
    }
    let mut map = BTreeMap::new();
    if !excludes.is_empty() {
        map.insert("exclude_paths".to_string(), serde_json::json!(excludes));
    }
    if !extra_prompt.is_empty() {
        map.insert("extra_prompt".to_string(), serde_json::json!(extra_prompt));
    }
    serde_json::to_string(&map).ok()
}

fn tar_gz_directory(dir: &str) -> Result<(Vec<u8>, String), String> {
    let path = std::path::Path::new(dir);
    if !path.is_dir() {
        return Err(format!("directory not found: {}", dir));
    }
    let abs = fs::canonicalize(path).map_err(|e| e.to_string())?;
    let name = abs.file_name().and_then(|n| n.to_str()).unwrap_or("archive").to_string();

    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut tw = tar::Builder::new(&mut gz);
        let mut walk = vec![abs.clone()];
        while let Some(current) = walk.pop() {
            let entries = fs::read_dir(&current).map_err(|e| e.to_string())?;
            for entry in entries {
                let entry = entry.map_err(|e| e.to_string())?;
                let ft = entry.file_type().map_err(|e| e.to_string())?;
                let p = entry.path();
                if ft.is_dir() {
                    let skip = p.file_name().and_then(|n| n.to_str())
                        .map(|n| EXCLUDED_DIRS.contains(&n)).unwrap_or(false);
                    if !skip {
                        walk.push(p);
                    }
                } else if ft.is_file() {
                    let rel = p.strip_prefix(&abs).map_err(|e| e.to_string())?;
                    let arc = std::path::Path::new(&name).join(rel);
                    let mut data = Vec::new();
                    fs::File::open(&p)?.read_to_end(&mut data)?;
                    let mut header = tar::Header::new_gnu();
                    header.set_path(&arc).map_err(|e| e.to_string())?;
                    header.set_size(data.len() as u64);
                    header.set_mode(0o644);
                    header.set_cksum();
                    tw.append(&header, data.as_slice()).map_err(|e| e.to_string())?;
                }
                // Symlinks and special files are skipped.
            }
        }
        tw.finish().map_err(|e| e.to_string())?;
    }
    let data = gz.finish().map_err(|e| e.to_string())?;
    Ok((data, name))
}

fn send_response(resp: reqwest::blocking::Response, url: &str) -> Result<Vec<u8>, String> {
    let status = resp.status();
    let bytes = resp.bytes().map_err(|e| e.to_string())?;
    if !status.is_success() {
        let text = String::from_utf8_lossy(&bytes);
        return Err(format!("HTTP {} from {}: {}", status.as_u16(), url,
                           &text.chars().take(500).collect::<String>()));
    }
    Ok(bytes.to_vec())
}

fn base_form(callback_url: &str, callback_secret: &str,
             excludes: &[String], extra_prompt: &str)
    -> reqwest::blocking::multipart::Form {
    let mut form = reqwest::blocking::multipart::Form::new();
    if !callback_url.is_empty() {
        form = form.text("callback_url", callback_url.to_string());
    }
    if !callback_secret.is_empty() {
        form = form.text("callback_secret", callback_secret.to_string());
    }
    if let Some(opts) = options_json(excludes, extra_prompt) {
        form = form.text("options", opts);
    }
    form
}

fn push_file(client: &reqwest::blocking::Client, base: &str, token: &str,
             callback_url: &str, callback_secret: &str,
             excludes: &[String], extra_prompt: &str, paths: &[String]) -> Result<Vec<u8>, String> {
    if paths.is_empty() {
        return Err("usage: push-file FILE [FILE...]".into());
    }
    let mut form = base_form(callback_url, callback_secret, excludes, extra_prompt);
    for p in paths {
        let data = fs::read(p).map_err(|e| format!("file not found: {}: {}", p, e))?;
        let fname = std::path::Path::new(p)
            .file_name().and_then(|n| n.to_str()).unwrap_or("upload").to_string();
        form = form.part("files", reqwest::blocking::multipart::Part::bytes(data).file_name(fname));
    }
    let url = format!("{}/v1/scan/file", base);
    let resp = client.post(&url)
        .header("Authorization", format!("Bearer {}", token))
        .header("User-Agent", "secret-scan-client/0.1 (rust, untested)")
        .multipart(form)
        .send()
        .map_err(|e| format!("POST {}: {}", url, e))?;
    send_response(resp, &url)
}

fn push_folder(client: &reqwest::blocking::Client, base: &str, token: &str,
               callback_url: &str, callback_secret: &str,
               excludes: &[String], extra_prompt: &str, dir: &str) -> Result<Vec<u8>, String> {
    let (data, name) = tar_gz_directory(dir)?;
    let fname = format!("{}.tar.gz", name);
    let mut form = base_form(callback_url, callback_secret, excludes, extra_prompt);
    form = form.text("filename", fname.clone());
    form = form.part("archive",
        reqwest::blocking::multipart::Part::bytes(data).file_name(fname).mime_str("application/gzip").unwrap());
    let url = format!("{}/v1/scan/archive", base);
    let resp = client.post(&url)
        .header("Authorization", format!("Bearer {}", token))
        .header("User-Agent", "secret-scan-client/0.1 (rust, untested)")
        .multipart(form)
        .send()
        .map_err(|e| format!("POST {}: {}", url, e))?;
    send_response(resp, &url)
}

fn push_repo(client: &reqwest::blocking::Client, base: &str, token: &str,
             callback_url: &str, callback_secret: &str,
             excludes: &[String], extra_prompt: &str,
             repo_url: &str, ref_: &str, base_ref: &str, git_token: &str) -> Result<Vec<u8>, String> {
    let mut payload = serde_json::Map::new();
    payload.insert("url".into(), serde_json::json!(repo_url));
    if !ref_.is_empty() {
        payload.insert("ref".into(), serde_json::json!(ref_));
    }
    if !base_ref.is_empty() {
        payload.insert("base_ref".into(), serde_json::json!(base_ref));
    }
    let gt = if git_token.is_empty() { env_or("SECRETSCAN_GIT_TOKEN", "") } else { git_token.to_string() };
    if !gt.is_empty() {
        payload.insert("git_token".into(), serde_json::json!(gt));
    }
    if !callback_url.is_empty() {
        payload.insert("callback_url".into(), serde_json::json!(callback_url));
    }
    if !callback_secret.is_empty() {
        payload.insert("callback_secret".into(), serde_json::json!(callback_secret));
    }
    if let Some(opts) = options_json(excludes, extra_prompt) {
        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&opts) {
            payload.insert("options".into(), parsed);
        }
    }
    let body = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let url = format!("{}/v1/scan/repository", base);
    let resp = client.post(&url)
        .header("Authorization", format!("Bearer {}", token))
        .header("Content-Type", "application/json")
        .header("User-Agent", "secret-scan-client/0.1 (rust, untested)")
        .body(body)
        .send()
        .map_err(|e| format!("POST {}: {}", url, e))?;
    send_response(resp, &url)
}

fn fetch_job(client: &reqwest::blocking::Client, base: &str, token: &str, job_id: &str) -> Result<Vec<u8>, String> {
    let url = format!("{}/v1/jobs/{}", base, job_id);
    request(client, "GET", &url, token, None, None)
}

fn print_json_pretty(bytes: &[u8]) {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(value) => {
            let formatted = serde_json::to_string_pretty(&value).unwrap_or_default();
            println!("{}", formatted);
        }
        Err(_) => println!("{}", String::from_utf8_lossy(bytes)),
    }
}

// Maps a job payload to an exit code and prints a RESULT line.
fn finish_from_job(bytes: &[u8]) -> i32 {
    print_json_pretty(bytes);
    let value: serde_json::Value = match serde_json::from_slice(bytes) {
        Ok(v) => v,
        Err(_) => {
            eprintln!("ERROR: cannot parse job response");
            return 2;
        }
    };
    let status = value.get("status").and_then(|s| s.as_str()).unwrap_or("");
    match status {
        "completed" => {
            let report_status = value.get("report").and_then(|r| r.get("status"))
                .and_then(|s| s.as_str()).unwrap_or("");
            match report_status {
                "fail" => {
                    eprintln!("RESULT: blocking findings detected (exit 1)");
                    1
                }
                "ok" | "warn" => {
                    eprintln!("RESULT: scan finished (status={})", report_status);
                    0
                }
                other => {
                    eprintln!("ERROR: unknown report status '{}' (exit 2)", other);
                    2
                }
            }
        }
        "failed" => {
            eprintln!("RESULT: job failed (exit 2)");
            2
        }
        other => {
            eprintln!("ERROR: unexpected job status: {}", other);
            2
        }
    }
}

fn poll_job(client: &reqwest::blocking::Client, base: &str, token: &str, job_id: &str,
            interval_secs: u64, timeout_secs: u64) -> i32 {
    let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
    loop {
        match fetch_job(client, base, token, job_id) {
            Ok(bytes) => {
                let status = serde_json::from_slice::<serde_json::Value>(&bytes)
                    .ok()
                    .and_then(|v| v.get("status").and_then(|s| s.as_str()).map(String::from))
                    .unwrap_or_default();
                match status.as_str() {
                    "completed" | "failed" => return finish_from_job(&bytes),
                    "queued" | "running" => {}
                    other => {
                        eprintln!("ERROR: unexpected job status: {}", other);
                        return 2;
                    }
                }
            }
            Err(e) => {
                eprintln!("ERROR: {}", e);
                return 2;
            }
        }
        if std::time::Instant::now() >= deadline {
            eprintln!("ERROR: timed out after {}s waiting for {}", timeout_secs, job_id);
            return 2;
        }
        std::thread::sleep(Duration::from_secs(interval_secs));
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    let base = env_or("SECRETSCAN_URL", DEFAULT_URL).trim_end_matches('/').to_string();
    let token = env_or("SECRETSCAN_TOKEN", "");
    let callback_url = env_or("SECRETSCAN_CALLBACK_URL", "");
    let callback_secret = env_or("SECRETSCAN_CALLBACK_SECRET", "");
    let poll_interval: u64 = env_or("SECRETSCAN_POLL_INTERVAL", "3").parse().unwrap_or(3);
    let poll_timeout: u64 = env_or("SECRETSCAN_POLL_TIMEOUT", "600").parse().unwrap_or(600);
    let no_poll = env::var("SECRETSCAN_NO_POLL").is_ok();

    // Hand-rolled flag parsing: --exclude and --extra-prompt may repeat;
    // everything else is positional. Flags may appear after the subcommand.
    let mut excludes: Vec<String> = Vec::new();
    let mut extra_prompt = String::new();
    let mut git_token = String::new();
    let mut ref_ = String::new();
    let mut base_ref = String::new();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--exclude" => {
                i += 1;
                if i >= args.len() { die("--exclude requires a value".into()); }
                excludes.push(args[i].clone());
            }
            "--extra-prompt" => {
                i += 1;
                if i >= args.len() { die("--extra-prompt requires a value".into()); }
                extra_prompt = args[i].clone();
            }
            "--git-token" => {
                i += 1;
                if i >= args.len() { die("--git-token requires a value".into()); }
                git_token = args[i].clone();
            }
            "--ref" => {
                i += 1;
                if i >= args.len() { die("--ref requires a value".into()); }
                ref_ = args[i].clone();
            }
            "--base-ref" => {
                i += 1;
                if i >= args.len() { die("--base-ref requires a value".into()); }
                base_ref = args[i].clone();
            }
            "-h" | "--help" | "help" => usage(),
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    if positional.first().map(String::as_str) == Some("version") {
        println!("secret-scan-rust {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if token.is_empty() {
        die("SECRETSCAN_TOKEN is not set".into());
    }

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap_or_else(|e| die(format!("http client: {}", e)));

    if positional.is_empty() {
        usage();
    }
    let cmd = positional.remove(0);
    let result = match cmd.as_str() {
        "push-file" => push_file(&client, &base, &token, &callback_url, &callback_secret,
                                 &excludes, &extra_prompt, &positional),
        "push-folder" => {
            if positional.len() != 1 { die("usage: push-folder DIR".into()); }
            push_folder(&client, &base, &token, &callback_url, &callback_secret,
                        &excludes, &extra_prompt, &positional[0])
        }
        "push-repo" => {
            if positional.len() != 1 { die("usage: push-repo GIT_URL".into()); }
            push_repo(&client, &base, &token, &callback_url, &callback_secret,
                      &excludes, &extra_prompt, &positional[0], &ref_, &base_ref, &git_token)
        }
        "status" => {
            if positional.len() != 1 { die("usage: status JOB_ID".into()); }
            fetch_job(&client, &base, &token, &positional[0])
        }
        other => die(format!("unknown command: {}", other)),
    };

    let bytes = match result {
        Ok(b) => b,
        Err(e) => die(e),
    };

    if cmd == "status" {
        exit(finish_from_job(&bytes));
    }

    let job_id = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("job_id").and_then(|s| s.as_str()).map(String::from));
    let job_id = match job_id {
        Some(id) => id,
        None => {
            eprintln!("ERROR: no job_id in response");
            print_json_pretty(&bytes);
            exit(2);
        }
    };
    eprintln!("Job accepted: {}", job_id);

    if no_poll {
        print_json_pretty(&bytes);
        exit(0);
    }
    exit(poll_job(&client, &base, &token, &job_id, poll_interval, poll_timeout));
}