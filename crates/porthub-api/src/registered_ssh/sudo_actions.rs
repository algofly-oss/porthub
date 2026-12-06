//! Noninteractive actions on the existing host connection, on a channel separate from the PTY.
use super::{client::Verify, file_upload::quote, *};
use russh::{client, ChannelMsg};
use tokio::sync::oneshot;

pub struct Request {
    pub action: String,
    pub reply: oneshot::Sender<ApiResult<Value>>,
    pub permit: tokio::sync::OwnedSemaphorePermit,
}

pub(super) fn valid(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 64
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn command(name: &str) -> String {
    let script = include_str!("sudo-actions.sh");
    format!("/bin/sh -c {} porthub {}", quote(script), quote(name))
}

const LIMIT: usize = 64 * 1024;
fn append(out: &mut Vec<u8>, bytes: &[u8]) -> bool {
    let len = bytes.len().min(LIMIT - out.len());
    out.extend_from_slice(&bytes[..len]);
    len < bytes.len()
}

pub(super) async fn run(ssh: &client::Handle<Verify>, request: Request) {
    let Request {
        action,
        mut reply,
        permit: _permit,
    } = request;
    let mut channel = tokio::select! {
        biased;
        _ = reply.closed() => return,
        channel = ssh.channel_open_session() => match channel {
            Ok(channel) => channel,
            Err(_) => { let _ = reply.send(Err(unavailable())); return; }
        },
    };
    let execute = async {
        channel
            .exec(true, command(&action))
            .await
            .map_err(|_| unavailable())?;
        channel.eof().await.map_err(|_| unavailable())?;
        let (mut stdout, mut stderr, mut code) = (Vec::new(), Vec::new(), None);
        let mut truncated = false;
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Data { data }) => truncated |= append(&mut stdout, &data),
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    truncated |= append(&mut stderr, &data)
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => code = Some(exit_status),
                Some(ChannelMsg::Failure | ChannelMsg::ExitSignal { .. }) => {
                    return Err(unavailable())
                }
                None | Some(ChannelMsg::Close) => break,
                _ => {}
            }
        }
        Ok(
            json!({"exitCode":code.ok_or_else(unavailable)?, "stdout":String::from_utf8_lossy(&stdout),
            "stderr":String::from_utf8_lossy(&stderr), "truncated":truncated}),
        )
    };
    let result = tokio::select! {
        biased;
        _ = reply.closed() => None,
        output = execute => Some(output),
    };
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), channel.close()).await;
    if let Some(output) = result {
        let _ = reply.send(output);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn names_and_output_are_bounded() {
        assert!(valid("restart-app2"));
        for name in [
            "",
            "-h",
            "../bin/sh",
            "foo bar",
            "id;ls",
            "a\nb",
            &"a".repeat(65),
        ] {
            assert!(!valid(name));
        }
        let mut output = vec![0; LIMIT - 1];
        assert!(append(&mut output, b"ab"));
        assert_eq!(output.len(), LIMIT);
        assert_eq!(output.last(), Some(&b'a'));
    }
}
