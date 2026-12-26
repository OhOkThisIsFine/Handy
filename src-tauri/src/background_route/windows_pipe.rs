//! Windows background delivery is direct IPC: do not spawn a user-writable
//! executable from Handy (which may be running at administrator integrity).

use std::io;
use std::os::windows::io::AsRawHandle;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    EqualSid, GetTokenInformation, IsValidSid, TokenUser, PSID, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
};

const MAX_PAYLOAD: usize = 65_536;
const MAX_RECEIPT: usize = 4096;
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// The SID points into storage, so keep both buffers alive while comparing.
unsafe fn process_user_sid(
    process: HANDLE,
    storage: &mut [u64; 16],
) -> windows::core::Result<PSID> {
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token)? };
    let mut written = 0;
    let result = unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(storage.as_mut_ptr().cast()),
            std::mem::size_of_val(storage) as u32,
            &mut written,
        )
    };
    let _ = unsafe { CloseHandle(token) };
    result?;
    let sid = unsafe { (*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid };
    if !unsafe { IsValidSid(sid) }.as_bool() {
        return Err(windows::core::Error::from_hresult(
            windows::Win32::Foundation::E_INVALIDARG,
        ));
    }
    Ok(sid)
}

/// Check the connected pipe's actual server process, not a user-provided PID.
/// Any missing handle or inability to read either SID means no transcript is
/// transferred. Query-only handles are closed on every path.
fn same_user_server(pipe: &NamedPipeClient) -> windows::core::Result<()> {
    unsafe {
        let mut pid = 0;
        GetNamedPipeServerProcessId(HANDLE(pipe.as_raw_handle()), &mut pid)?;
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)?;
        let result = (|| {
            let mut ours = [0u64; 16];
            let mut theirs = [0u64; 16];
            let own = process_user_sid(GetCurrentProcess(), &mut ours)?;
            let server = process_user_sid(process, &mut theirs)?;
            EqualSid(own, server)
        })();
        let _ = CloseHandle(process);
        result
    }
}

/// Connect to the exact token only. A brief reconnect delay is normal when the
/// controller arms its pipe. Never retry after writing any transcription bytes.
async fn connect(token: &str) -> io::Result<NamedPipeClient> {
    let path = format!(r"\\.\pipe\HandyBackground-{token}");
    loop {
        // SECURITY_ANONYMOUS (0); ClientOptions adds SECURITY_SQOS_PRESENT.
        // The server cannot impersonate the elevated client. This is stricter
        // than Tokio's identification-only default.
        match ClientOptions::new().security_qos_flags(0).open(&path) {
            Ok(pipe) => return Ok(pipe),
            Err(e) if matches!(e.raw_os_error(), Some(2 | 231)) => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn send(token: &str, text: &str) -> Result<(), String> {
    let length = b"TEXT:".len() + text.len();
    if length > MAX_PAYLOAD {
        return Err("Background transcript exceeds the IPC payload limit".into());
    }

    let mut pipe = connect(token)
        .await
        .map_err(|_| "Background target pipe unavailable".to_string())?;
    same_user_server(&pipe)
        .map_err(|_| "Background target pipe identity could not be verified".to_string())?;

    // Explicit byte count and literal UTF-8, with no transcript in a process
    // command line, environment variable or log.
    let transfer = async {
        pipe.write_all(&(length as u32).to_le_bytes()).await?;
        pipe.write_all(b"TEXT:").await?;
        pipe.write_all(text.as_bytes()).await?;
        pipe.flush().await?;
        let mut length_bytes = [0u8; 4];
        pipe.read_exact(&mut length_bytes).await?;
        let receipt_length = u32::from_le_bytes(length_bytes) as usize;
        if receipt_length == 0 || receipt_length > MAX_RECEIPT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid receipt length",
            ));
        }
        let mut receipt = vec![0; receipt_length];
        pipe.read_exact(&mut receipt).await?;
        if receipt != b"DELIVERED" {
            return Err(io::Error::other("delivery not acknowledged"));
        }
        Ok::<(), io::Error>(())
    };
    transfer
        .await
        .map_err(|_| "Background delivery failed; native paste intentionally skipped".into())
}

pub(super) async fn deliver(token: &str, text: &str) -> Result<(), String> {
    tokio::time::timeout(DELIVERY_TIMEOUT, send(token, text))
        .await
        .map_err(|_| "Background delivery timed out".to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

    fn new_server() -> (String, NamedPipeServer) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let token = format!(
            "{:016x}{:016x}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = format!(r"\\.\pipe\HandyBackground-{token}");
        let server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(path)
            .expect("create isolated test pipe");
        (token, server)
    }

    async fn receive(mut server: NamedPipeServer, reply: &[u8]) -> Vec<u8> {
        server.connect().await.expect("connected");
        let mut length = [0; 4];
        server.read_exact(&mut length).await.expect("length");
        let mut payload = vec![0; u32::from_le_bytes(length) as usize];
        server.read_exact(&mut payload).await.expect("payload");
        server
            .write_all(&(reply.len() as u32).to_le_bytes())
            .await
            .expect("receipt length");
        server.write_all(reply).await.expect("receipt");
        // Keep the test server alive until the client consumes its receipt.
        tokio::time::sleep(Duration::from_millis(50)).await;
        payload
    }

    #[tokio::test]
    async fn same_user_pipe_delivers_exact_utf8() {
        let (token, server) = new_server();
        let text = "Unicode cafÃ©, quote \"literal\", line\nsecond";
        let (outcome, received) =
            tokio::join!(deliver(&token, text), receive(server, b"DELIVERED"));
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(received, format!("TEXT:{text}").into_bytes());
    }

    #[tokio::test]
    async fn server_cannot_obtain_client_impersonation_token() {
        use windows::Win32::Security::RevertToSelf;
        use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
        use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

        let (token, mut server) = new_server();
        let peer = async {
            server.connect().await.expect("connected");
            let mut length = [0; 4];
            server.read_exact(&mut length).await.expect("length");
            let mut payload = vec![0; u32::from_le_bytes(length) as usize];
            server.read_exact(&mut payload).await.expect("payload");
            // Windows may refuse impersonation outright, or supply an anonymous
            // token which cannot be opened. Revert synchronously before any
            // await or assertion so no Tokio thread retains impersonation.
            unsafe {
                if ImpersonateNamedPipeClient(HANDLE(server.as_raw_handle())).is_ok() {
                    let mut token = HANDLE::default();
                    let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
                    let reverted = RevertToSelf();
                    if opened.is_ok() {
                        let _ = CloseHandle(token);
                    }
                    assert!(reverted.is_ok());
                    assert!(opened.is_err(), "server acquired a usable client token");
                }
            }
            server.write_all(&9u32.to_le_bytes()).await.unwrap();
            server.write_all(b"DELIVERED").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        };
        let (outcome, _) = tokio::join!(deliver(&token, "draft"), peer);
        assert!(outcome.is_ok(), "{outcome:?}");
    }

    #[tokio::test]
    async fn non_success_receipt_fails_closed() {
        let (token, server) = new_server();
        let (outcome, _) = tokio::join!(deliver(&token, "draft"), receive(server, b"STALE"));
        assert!(outcome.is_err());
    }

    #[tokio::test]
    async fn oversized_transcript_rejected_before_connection() {
        let (_, server) = new_server();
        assert!(
            send("00112233445566778899aabbccddeeff", &"x".repeat(MAX_PAYLOAD))
                .await
                .is_err()
        );
        drop(server);
    }
}
