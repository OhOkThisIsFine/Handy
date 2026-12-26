//! Explicit caller-owned background transcription route. No global paste setting.
use tauri::AppHandle;

#[cfg(windows)]
mod windows_pipe;

#[cfg(not(windows))]
use {
    std::{process::Stdio, time::Duration},
    tokio::{io::AsyncWriteExt, process::Command},
};

const PREFIX: &str = "transcribe_background:";
const START: &str = "--start-background-transcription";
const STOP: &str = "--stop-background-transcription";

pub fn parse_token(token: &str) -> Result<String, String> {
    if token.len() == 32 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(token.to_ascii_lowercase())
    } else {
        Err("a 32-digit hexadecimal capture token is required".into())
    }
}

pub fn binding(token: &str) -> Option<String> {
    parse_token(token)
        .ok()
        .map(|token| format!("{PREFIX}{token}"))
}

pub fn token_from_binding(id: &str) -> Option<&str> {
    let token = id.strip_prefix(PREFIX)?;
    parse_token(token).ok()?;
    Some(token)
}

/// Single-instance callback receives argv, not the original parsed CliArgs.
/// Detect the background route, then reuse the main CLI parser and its conflicts.
pub fn parse_forwarded(args: &[String]) -> Option<Result<(String, bool), String>> {
    use clap::Parser;
    if !args.iter().skip(1).any(|arg| {
        [START, STOP].iter().any(|flag| {
            arg.as_str() == *flag || arg.strip_prefix(*flag).is_some_and(|v| v.starts_with('='))
        })
    }) {
        return None;
    }
    Some(
        crate::cli::CliArgs::try_parse_from(args)
            .map_err(|_| "Malformed background transcription command".to_string())
            .and_then(|cli| {
                cli.start_background_transcription
                    .map(|token| (token, true))
                    .or_else(|| {
                        cli.stop_background_transcription
                            .map(|token| (token, false))
                    })
                    .ok_or_else(|| "Missing background transcription command".to_string())
            }),
    )
}

/// Deliver only to the recording's explicitly selected external route.
/// Windows never executes a helper in user-writable app data, even when
/// Handy runs elevated. Other platforms use the existing executable-hook
/// convention. Failure must not fall back to native paste or native Enter.
pub async fn deliver(
    app: &AppHandle,
    token: &str,
    text: &str,
) -> Result<crate::utils::PasteOutcome, String> {
    let token = parse_token(token)?;
    #[cfg(windows)]
    {
        let _ = app;
        windows_pipe::deliver(&token, text).await?;
        Ok(crate::utils::PasteOutcome::Pasted)
    }
    #[cfg(not(windows))]
    {
        deliver_to_helper(app, &token, text).await
    }
}

#[cfg(not(windows))]
async fn deliver_to_helper(
    app: &AppHandle,
    token: &str,
    text: &str,
) -> Result<crate::utils::PasteOutcome, String> {
    // Do not launch a user-configurable executable as root or from a
    // setuid installation. Windows uses direct local IPC instead.
    #[cfg(unix)]
    if unsafe { libc::geteuid() == 0 || libc::geteuid() != libc::getuid() } {
        return Err("External background helper unavailable with elevated privileges".into());
    }
    let dir = crate::portable::app_data_dir(app)
        .map_err(|_| "Background route unavailable".to_string())?;
    let helper = dir.join("hooks").join("background-paste");
    if !helper.is_file() {
        return Err("Background capture helper is not configured".into());
    }
    let mut child = Command::new(&helper)
        .arg("--deliver-session")
        .arg(token)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| "Could not launch background capture helper".to_string())?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| "Background input unavailable".to_string())?;
    let outcome = tokio::time::timeout(Duration::from_secs(5), async move {
        input.write_all(text.as_bytes()).await?;
        drop(input);
        child.wait().await
    })
    .await
    .map_err(|_| "Background delivery timed out".to_string())?
    .map_err(|_| "Background delivery failed".to_string())?;
    if outcome.success() {
        Ok(crate::utils::PasteOutcome::Pasted)
    } else {
        Err("Background target unavailable; native paste intentionally skipped".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_commands_are_explicit() {
        let token = "0123456789abcdef0123456789abcdef";
        let args = |parts: &[&str]| parts.iter().map(|v| v.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_forwarded(&args(&["handy", START, token]))
                .unwrap()
                .unwrap(),
            (token.to_string(), true)
        );
        assert_eq!(
            parse_forwarded(&args(&["handy", STOP, token]))
                .unwrap()
                .unwrap(),
            (token.to_string(), false)
        );
        assert!(
            parse_forwarded(&args(&["handy", START, token, "--toggle-transcription"]))
                .unwrap()
                .is_err()
        );
        assert!(
            parse_forwarded(&args(&["handy", START, token, STOP, token]))
                .unwrap()
                .is_err()
        );
        assert!(parse_forwarded(&args(&["handy", START, "bad"]))
            .unwrap()
            .is_err());
        for conflicting in ["--list-models", "--list-devices", "--cancel"] {
            assert!(
                parse_forwarded(&args(&["handy", START, token, conflicting]))
                    .unwrap()
                    .is_err()
            );
        }
        assert!(
            parse_forwarded(&args(&["handy", START, token, START, token]))
                .unwrap()
                .is_err()
        );
        assert!(
            parse_forwarded(&args(&["handy", START, token, "-ffile.wav"]))
                .unwrap()
                .is_err()
        );
        assert!(parse_forwarded(&args(&["handy", "--toggle-transcription"])).is_none());
        assert_eq!(
            parse_forwarded(&vec!["handy".to_string(), format!("{STOP}={token}")])
                .unwrap()
                .unwrap(),
            (token.to_string(), false)
        );
    }

    #[test]
    fn binding_and_token_validation() {
        let token = "0123456789ABCDEF0123456789ABCDEF";
        let id = binding(token).unwrap();
        assert_eq!(
            token_from_binding(&id),
            Some("0123456789abcdef0123456789abcdef")
        );
        assert!(binding("bad").is_none());
        assert!(token_from_binding("transcribe").is_none());
    }
}
