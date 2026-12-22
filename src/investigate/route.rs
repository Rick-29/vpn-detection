use std::io;
use std::net::IpAddr;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

/// One router on the way to an address.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[non_exhaustive]
pub struct Hop {
    /// 1 is the nearest.
    pub number: u32,
    /// `None` if it did not answer, which is common and harmless.
    pub address: Option<IpAddr>,
    /// Fastest answer.
    pub rtt: Option<Duration>,
}

fn command(ip: IpAddr) -> Command {
    // `ip` is a parsed address, so it cannot be mistaken for an option.
    let target = ip.to_string();
    if cfg!(windows) {
        let mut command = Command::new("tracert");
        command.args(["-d", "-w", "700", "-h", "30", &target]);
        command
    } else {
        let v6_program = cfg!(target_os = "macos") && ip.is_ipv6();
        let mut command = Command::new(if v6_program {
            "traceroute6"
        } else {
            "traceroute"
        });
        command.args(["-n", "-w", "1", "-m", "30", &target]);
        command
    }
}

pub(super) async fn trace(ip: IpAddr, mut on_hop: impl FnMut(Hop)) -> io::Result<()> {
    let mut child = command(ip)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    if let Some(output) = child.stdout.take() {
        let mut output = BufReader::new(output);
        let mut line = Vec::new();
        // Bytes, because Windows prints messages in a legacy encoding.
        while output.read_until(b'\n', &mut line).await? > 0 {
            if let Some(hop) = parse(&String::from_utf8_lossy(&line)) {
                on_hop(hop);
            }
            line.clear();
        }
    }
    child.wait().await?;
    Ok(())
}

/// Reads `  2  1 ms  <1 ms  * 10.0.0.1` and ` 2  10.0.0.1  1.5 ms  0.9 ms  *` alike.
/// Relies on numbers and addresses only, since messages are translated.
fn parse(line: &str) -> Option<Hop> {
    let mut words = line.split_whitespace();
    let number = words.next()?.parse().ok()?;
    let words: Vec<&str> = words.collect();
    let fastest = words
        .windows(2)
        .filter_map(|pair| match pair {
            [value, "ms"] => value.trim_start_matches('<').parse::<f64>().ok(),
            _ => None,
        })
        .min_by(f64::total_cmp);
    Some(Hop {
        number,
        address: words.iter().find_map(|w| w.parse().ok()),
        rtt: fastest.and_then(|ms| Duration::try_from_secs_f64(ms / 1000.0).ok()),
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn reads_windows_and_unix_output() {
        for (line, number, address, micros) in [
            (
                "  1     2 ms    <1 ms     4 ms  10.0.1.254 \r\n",
                1,
                Some("10.0.1.254"),
                Some(1000),
            ),
            (
                " 12  149.14.123.154  20.5 ms  19.25 ms *\n",
                12,
                Some("149.14.123.154"),
                Some(19250),
            ),
            (
                "  3     *        *        *     Zeit\u{fffd}berschreitung der Anforderung.",
                3,
                None,
                None,
            ),
            (" 4  2001:db8::1  7 ms", 4, Some("2001:db8::1"), Some(7000)),
        ] {
            let hop = parse(line).unwrap();
            assert_eq!(hop.number, number);
            assert_eq!(hop.address, address.map(|a| a.parse().unwrap()));
            assert_eq!(hop.rtt, micros.map(Duration::from_micros));
        }
        for other in [
            "",
            "Trace complete.",
            "Tracing route to 1.2.3.4 over a maximum of 30 hops",
        ] {
            assert_eq!(parse(other), None);
        }
    }
}
