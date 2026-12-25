//! Read a one-time invite from standard input.
//!
//! An invite lets whoever has it join, and any user of the machine can read the
//! arguments of a running command. So it is typed or piped in instead.

use std::io::{BufRead, IsTerminal, Write};
use std::os::fd::{AsRawFd, RawFd};

use pqpn_client::Invite;

use crate::CliError;

/// Far more than an invite with several embedded certificates.
const MAX_LEN: usize = 64 * 1024;

/// Stops a terminal from showing what is typed, until dropped.
///
/// Line editing is off as well: with it a terminal cuts lines at 4096 bytes.
/// Then so are signals, as Ctrl-C would leave the terminal in this state.
struct HiddenInput {
    fd: RawFd,
    saved: libc::termios,
}

impl HiddenInput {
    fn new(fd: RawFd) -> std::io::Result<Self> {
        // SAFETY: termios is plain data, valid when zeroed; tcgetattr fills it.
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: `saved` outlives the call; a bad `fd` only gives an error.
        if unsafe { libc::tcgetattr(fd, &raw mut saved) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut hidden = saved;
        hidden.c_lflag &= !(libc::ECHO | libc::ICANON | libc::ISIG);
        hidden.c_cc[libc::VMIN] = 1;
        hidden.c_cc[libc::VTIME] = 0;
        // SAFETY: as above; `hidden` is a valid termios.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const hidden) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Self { fd, saved })
    }
}

impl Drop for HiddenInput {
    fn drop(&mut self) {
        // SAFETY: `saved` came from tcgetattr on the same descriptor.
        unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.saved) };
    }
}

/// The first line of `input`; anything after it is left for later prompts.
/// `keys`: act on Backspace, Ctrl-C and Ctrl-D, which the terminal does not.
fn read_line(input: &mut impl BufRead, keys: bool) -> Result<String, CliError> {
    let mut line = Vec::new();
    while let Some(&byte) = input.fill_buf()?.first() {
        input.consume(1);
        match byte {
            b'\n' => break,
            3 | 4 if keys => return Err("join cancelled".into()),
            8 | 0x7f if keys => {
                line.pop();
            }
            _ if line.len() >= MAX_LEN => return Err("the invite link is too long".into()),
            _ => line.push(byte),
        }
    }
    let line = String::from_utf8(line).map_err(|_| "the invite link is not valid text")?;
    let line = line.trim();
    if line.is_empty() {
        return Err(
            "no invite link; paste it when asked, or pipe it to standard input (`pqpn join < FILE`)"
                .into(),
        );
    }
    Ok(line.to_owned())
}

/// Ask for the invite on a terminal, or take it from the first line of standard input.
pub fn read_invite() -> Result<Invite, CliError> {
    let stdin = std::io::stdin();
    let line = if stdin.is_terminal() {
        let mut err = std::io::stderr();
        write!(
            err,
            "Paste the invite link (it is not shown) and press Enter: "
        )?;
        err.flush()?;
        let hidden = HiddenInput::new(stdin.as_raw_fd())?;
        let line = read_line(&mut stdin.lock(), true);
        drop(hidden);
        writeln!(err)?;
        line
    } else {
        read_line(&mut stdin.lock(), false)
    }?;
    Ok(line.parse()?)
}

/// Why an invite given as an argument is refused. It does not repeat the invite.
pub const REFUSED_ARGUMENT: &str = "\
an invite link must not be on the command line, where other users of this computer can see it.
Run `pqpn join` without it and paste the link when asked, or pipe it to standard input.
If others use this computer, revoke this invite and make a new one.";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_one_line_and_leaves_the_answers() {
        let mut input = &b" pqpn://join?x \nyes\n"[..];
        assert_eq!(read_line(&mut input, false).unwrap(), "pqpn://join?x");
        assert_eq!(input, b"yes\n");
        assert_eq!(
            read_line(&mut &b"no newline"[..], false).unwrap(),
            "no newline"
        );
        assert!(read_line(&mut &b"\n"[..], false).is_err());
        assert!(read_line(&mut &vec![b'a'; MAX_LEN + 1][..], false).is_err());
    }

    #[test]
    fn typed_input_can_be_corrected_or_cancelled() {
        assert_eq!(read_line(&mut &b"abd\x7fc\n"[..], true).unwrap(), "abc");
        assert!(read_line(&mut &b"ab\x03\n"[..], true).is_err());
    }
}
