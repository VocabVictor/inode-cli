use crate::LoginArgs;
use anyhow::{Result, ensure};
use std::io::{self, BufRead, Read, Write};
use zeroize::Zeroizing;

const MAX_PASSWORD_BYTES: usize = 4096;

pub(super) fn protect_process() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        // Disable process dumps (including piped core handlers) before reading credentials.
        let limits = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limits) } != 0
            || unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

pub(super) fn credentials(args: &LoginArgs) -> Result<(String, Zeroizing<String>)> {
    let username = if let Some(user) = &args.user {
        user.clone()
    } else {
        ensure!(!args.password_stdin, "--password-stdin requires --user");
        print!("Username: ");
        io::stdout().flush()?;
        let mut user = String::new();
        io::stdin().lock().take(513).read_line(&mut user)?;
        user.trim().to_owned()
    };
    ensure!(
        !username.is_empty() && username.len() <= 512 && !username.chars().any(char::is_control),
        "Invalid username"
    );
    let password = if args.password_stdin {
        read_password(io::stdin().lock())?
    } else {
        Zeroizing::new(rpassword::prompt_password("Password: ")?)
    };
    ensure!(!password.is_empty(), "Password is required");
    ensure!(
        password.len() <= MAX_PASSWORD_BYTES,
        "Password input too long"
    );
    Ok((username, password))
}

fn read_password(reader: impl BufRead) -> Result<Zeroizing<String>> {
    let mut line = Zeroizing::new(String::with_capacity(MAX_PASSWORD_BYTES + 3));
    reader
        .take((MAX_PASSWORD_BYTES + 3) as u64)
        .read_line(&mut line)?;
    if line.ends_with('\n') {
        line.pop();
        if line.ends_with('\r') {
            line.pop();
        }
    }
    ensure!(line.len() <= MAX_PASSWORD_BYTES, "Password input too long");
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounds_stdin_and_preserves_password_whitespace() {
        assert_eq!(read_password(&b" a b \r\n"[..]).unwrap().as_str(), " a b ");
        let exact = format!("{}\r\n", "a".repeat(MAX_PASSWORD_BYTES));
        assert_eq!(
            read_password(exact.as_bytes()).unwrap().len(),
            MAX_PASSWORD_BYTES
        );
        assert!(read_password("a".repeat(MAX_PASSWORD_BYTES + 1).as_bytes()).is_err());
    }
}
