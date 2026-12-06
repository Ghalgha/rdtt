use std::error::Error;
use std::fs;
use std::io::{self, Read};
use std::process::{Command, Stdio};

pub fn load_optional_secret(value: &str, path: &str) -> Result<String, String> {
    if path.is_empty() {
        return Ok(value.to_string());
    }
    let data = fs::read(path).map_err(|error| error.to_string())?;
    let secret = String::from_utf8_lossy(&data).trim().to_string();
    if secret.is_empty() {
        return Err(format!("пустой файл {path}"));
    }
    Ok(secret)
}

#[cfg(unix)]
pub fn run_cmd(name: &str, args: &[&str]) -> (String, Option<io::Error>) {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;

    let (reader, writer) = match UnixStream::pair() {
        Ok(pair) => pair,
        Err(error) => return (String::new(), Some(error)),
    };
    let stderr = match writer.try_clone() {
        Ok(stream) => stream,
        Err(error) => return (String::new(), Some(error)),
    };
    let stdout_fd: OwnedFd = writer.into();
    let stderr_fd: OwnedFd = stderr.into();
    let mut child = match Command::new(name)
        .args(args)
        .stdout(Stdio::from(fs::File::from(stdout_fd)))
        .stderr(Stdio::from(fs::File::from(stderr_fd)))
        .spawn()
    {
        Ok(child) => child,
        Err(error) => return (String::new(), Some(error)),
    };

    let mut output = Vec::new();
    let read_result = reader.take(u64::MAX).read_to_end(&mut output);
    let status = child.wait();
    if let Err(error) = read_result {
        return (String::from_utf8_lossy(&output).trim().to_string(), Some(error));
    }
    match status {
        Ok(status) => {
            let text = String::from_utf8_lossy(&output).trim().to_string();
            let error = if status.success() {
                None
            } else {
                Some(io::Error::other(format!("command exited with status {status}")))
            };
            (text, error)
        }
        Err(error) => (String::from_utf8_lossy(&output).trim().to_string(), Some(error)),
    }
}

#[cfg(not(unix))]
pub fn run_cmd(name: &str, args: &[&str]) -> (String, Option<io::Error>) {
    match Command::new(name).args(args).output() {
        Ok(output) => {
            let mut combined = output.stdout;
            combined.extend_from_slice(&output.stderr);
            let text = String::from_utf8_lossy(&combined).trim().to_string();
            let error = if output.status.success() {
                None
            } else {
                Some(io::Error::other(format!("command exited with status {}", output.status)))
            };
            (text, error)
        }
        Err(error) => (String::new(), Some(error)),
    }
}

pub fn run_cmd_silent(name: &str, args: &[&str]) -> String {
    run_cmd(name, args).0
}

pub fn command_exists(name: &str) -> bool {
    let candidate = std::path::Path::new(name);
    if candidate.components().count() > 1 {
        return is_executable(candidate);
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path).any(|directory| is_executable(&directory.join(name)))
}

#[cfg(unix)]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path)
        .map(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &std::path::Path) -> bool {
    path.is_file()
}

pub fn is_net_timeout(error: &(dyn Error + 'static)) -> bool {
    error.downcast_ref::<io::Error>()
        .is_some_and(|io_error| io_error.kind() == io::ErrorKind::TimedOut)
}

pub fn get_default_interface() -> String {
    let output = run_cmd_silent(
        "bash",
        &["-c", "ip route show default | awk '/default/ {print $5}' | head -1"],
    );
    if !output.is_empty() {
        return output.trim().to_string();
    }

    let output = run_cmd_silent(
        "bash",
        &["-c", "ip -o link show | awk -F': ' '{print $2}' | grep -v -E 'lo|wg|tun|wdtt' | head -1"],
    );
    if !output.is_empty() {
        return output.trim().to_string();
    }
    "eth0".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn optional_secret_preserves_value_without_path() {
        assert_eq!(load_optional_secret("secret", "").unwrap(), "secret");
    }

    #[test]
    fn timeout_detection_uses_io_timeout_kind() {
        let error = io::Error::new(io::ErrorKind::TimedOut, "timeout");
        assert!(is_net_timeout(&error));
        let other = io::Error::other("failure");
        assert!(!is_net_timeout(&other));
    }

    #[test]
    fn command_lookup_finds_shell_when_available() {
        assert!(command_exists("sh"));
    }

    #[cfg(unix)]
    #[test]
    fn command_combines_stdout_and_stderr() {
        let (output, error) = run_cmd("sh", &["-c", "printf out; printf err >&2"]);
        assert_eq!(output, "outerr");
        assert!(error.is_none());
    }
}
