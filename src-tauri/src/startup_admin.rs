//! Opt-in Windows startup elevation. Only ordinary desktop launches may ask
//! Windows for elevation; CLI controls and headless tools keep their caller's
//! integrity. No cached privilege, alternate-account credentials or service.
use crate::cli::CliArgs;
use std::path::{Path, PathBuf};

fn ordinary_launch_args(args: &CliArgs) -> Option<String> {
    if args.toggle_transcription
        || args.toggle_post_process
        || args.cancel
        || args.transcribe_file.is_some()
        || args.list_devices
        || args.list_models
        || args.model.is_some()
        || args.device_index.is_some()
        || args.repeat.is_some()
        || args.json
    {
        return None;
    }
    let mut flags = Vec::new();
    if args.start_hidden {
        flags.push("--start-hidden");
    }
    if args.no_tray {
        flags.push("--no-tray");
    }
    if args.debug {
        flags.push("--debug");
    }
    Some(flags.join(" "))
}

fn opted_in(path: &Path) -> Result<bool, &'static str> {
    let Some(settings) = std::fs::read(path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
        .and_then(|mut value| value.get_mut("settings").map(std::mem::take))
    else {
        return Ok(false);
    };
    if settings
        .get("always_request_admin")
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        return Ok(false);
    }
    // Do not opt into elevated execution for a configured third-party script
    // or transcription hook. Manual elevation remains the user's choice.
    if settings.get("paste_method").and_then(|v| v.as_str()) == Some("external_script") {
        return Err("Administrator startup skipped: external script paste is selected");
    }
    if !path
        .parent()
        .is_some_and(|dir| matches!(dir.join("hooks/transcription").try_exists(), Ok(false)))
    {
        return Err(
            "Administrator startup skipped: transcription hook present or unavailable to inspect",
        );
    }
    Ok(true)
}

fn store_path(portable: Option<&Path>, roaming: &Path, identifier: &str) -> PathBuf {
    portable
        .map(Path::to_path_buf)
        .unwrap_or_else(|| roaming.join(identifier))
        .join(crate::settings::SETTINGS_STORE_PATH)
}

#[cfg(windows)]
mod windows_impl {
    use super::*;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use windows::core::{w, PCWSTR};
    use windows::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{
            GetTokenInformation, TokenElevationType, TokenElevationTypeLimited,
            TOKEN_ELEVATION_TYPE, TOKEN_QUERY,
        },
        System::{
            Com::CoTaskMemFree,
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
        UI::{
            Shell::{
                FOLDERID_RoamingAppData, SHGetKnownFolderPath, ShellExecuteW, KF_FLAG_DEFAULT,
            },
            WindowsAndMessaging::{FindWindowW, SW_SHOWNORMAL},
        },
    };

    fn wide(value: &std::ffi::OsStr) -> Vec<u16> {
        value.encode_wide().chain(std::iter::once(0)).collect()
    }

    fn roaming_data() -> windows::core::Result<PathBuf> {
        unsafe {
            let path = SHGetKnownFolderPath(&FOLDERID_RoamingAppData, KF_FLAG_DEFAULT, None)?;
            let result = PathBuf::from(std::ffi::OsString::from_wide(path.as_wide()));
            CoTaskMemFree(Some(path.0.cast()));
            Ok(result)
        }
    }

    // Only a split-token admin at normal integrity may request elevation.
    // Already elevated, standard-user and unknown token states never relaunch.
    fn limited_token() -> bool {
        unsafe {
            let mut token = HANDLE::default();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION_TYPE::default();
            let mut returned = 0;
            let result = GetTokenInformation(
                token,
                TokenElevationType,
                Some((&mut elevation as *mut TOKEN_ELEVATION_TYPE).cast()),
                std::mem::size_of_val(&elevation) as u32,
                &mut returned,
            );
            let _ = CloseHandle(token);
            result.is_ok() && elevation == TokenElevationTypeLimited
        }
    }

    // The Windows Tauri single-instance plugin creates this message window.
    // Avoid prompting for elevation when a running instance can handle the
    // ordinary open request instead. The plugin still owns singleton policy.
    fn instance_running(identifier: &str) -> bool {
        let class = wide(std::ffi::OsStr::new(&format!("{identifier}-sic")));
        let title = wide(std::ffi::OsStr::new(&format!("{identifier}-siw")));
        unsafe { FindWindowW(PCWSTR(class.as_ptr()), PCWSTR(title.as_ptr())).is_ok() }
    }

    pub(super) fn request(args: &CliArgs, identifier: &str) -> Result<bool, &'static str> {
        let Some(flags) = ordinary_launch_args(args) else {
            return Ok(false);
        };
        if !limited_token() || instance_running(identifier) {
            return Ok(false);
        }
        let portable = crate::portable::data_dir().map(PathBuf::as_path);
        let path = if portable.is_some() {
            store_path(portable, Path::new(""), identifier)
        } else {
            let Ok(roaming) = roaming_data() else {
                return Ok(false);
            };
            store_path(None, &roaming, identifier)
        };
        if !opted_in(&path)? {
            return Ok(false);
        }
        let Ok(exe) = std::env::current_exe() else {
            return Ok(false);
        };
        // Ordinary GUI launches have no relative path arguments. Keep the
        // elevated process in its own install directory, not an arbitrary cwd.
        let Some(directory) = exe.parent() else {
            return Ok(false);
        };
        let cwd = wide(directory.as_os_str());
        let exe = wide(exe.as_os_str());
        let flags = wide(std::ffi::OsStr::new(&flags));
        // Windows owns the ordinary UAC consent prompt. On refusal/failure
        // ShellExecuteW returns <=32: continue normally rather than retrying.
        let outcome = unsafe {
            ShellExecuteW(
                None,
                w!("runas"),
                PCWSTR(exe.as_ptr()),
                PCWSTR(flags.as_ptr()),
                PCWSTR(cwd.as_ptr()),
                SW_SHOWNORMAL,
            )
        };
        if outcome.0 as isize > 32 {
            Ok(true)
        } else {
            Err("Administrator startup was declined or unavailable; running normally")
        }
    }
}

#[cfg(windows)]
pub fn request(args: &CliArgs, identifier: &str) -> Result<bool, &'static str> {
    windows_impl::request(args, identifier)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn excludes_cli_controls_and_tools() {
        for command in [
            vec!["--toggle-transcription"],
            vec!["--toggle-post-process"],
            vec!["--cancel"],
            vec!["--transcribe-file", "sample.wav"],
            vec!["--list-devices"],
            vec!["--list-models"],
            vec!["--model", "small"],
            vec!["--device-index", "0"],
            vec!["--repeat", "2"],
            vec!["--json"],
        ] {
            let args = CliArgs::parse_from(std::iter::once("handy").chain(command));
            assert_eq!(ordinary_launch_args(&args), None);
        }
        for flag in ["--help", "--version"] {
            assert!(CliArgs::try_parse_from(["handy", flag]).is_err());
        }
    }

    #[test]
    fn preserves_only_known_desktop_flags() {
        assert_eq!(
            ordinary_launch_args(&CliArgs::default()).as_deref(),
            Some("")
        );
        let args = CliArgs::parse_from(["handy", "--start-hidden", "--no-tray", "--debug"]);
        assert_eq!(
            ordinary_launch_args(&args).as_deref(),
            Some("--start-hidden --no-tray --debug")
        );
    }

    #[test]
    fn resolves_portable_and_installed_store() {
        let roam = Path::new("roaming");
        let portable = Path::new("portable-data");
        assert_eq!(
            store_path(None, roam, "id"),
            roam.join("id/settings_store.json")
        );
        assert_eq!(
            store_path(Some(portable), roam, "id"),
            portable.join("settings_store.json")
        );
    }

    #[test]
    fn missing_invalid_or_non_boolean_pref_is_off() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings_store.json");
        assert_eq!(opted_in(&path), Ok(false));
        for (json, expected) in [
            ("{", false),
            ("{}", false),
            (r#"{"settings":{"always_request_admin":"true"}}"#, false),
            (r#"{"settings":{"always_request_admin":false}}"#, false),
            (r#"{"settings":{"always_request_admin":true}}"#, true),
        ] {
            std::fs::write(&path, json).unwrap();
            assert_eq!(opted_in(&path), Ok(expected));
        }
        std::fs::write(
            &path,
            r#"{"settings":{"always_request_admin":true,"paste_method":"external_script"}}"#,
        )
        .unwrap();
        assert!(opted_in(&path).is_err());
        std::fs::write(&path, r#"{"settings":{"always_request_admin":true}}"#).unwrap();
        let hooks = dir.path().join("hooks");
        std::fs::create_dir(&hooks).unwrap();
        std::fs::write(hooks.join("transcription"), "fixture only").unwrap();
        assert!(opted_in(&path).is_err());
        std::fs::remove_file(hooks.join("transcription")).unwrap();
        std::fs::remove_dir(hooks).unwrap();
        std::fs::remove_file(path).unwrap();
    }
}
