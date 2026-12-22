//! Prints what is known about IP addresses. See `vpn-detection --help`.

mod tui;

use std::error::Error;
use std::io::{IsTerminal, Write};
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use vpn_detection::{
    Investigator, IpDetails, IpInfo, IpKind, ProxyCheckVerifier, VpnDetector, default_databases,
};

/// Shows who owns an IP address, where it is, and whether it is a VPN, proxy, Tor or server.
///
/// Owner and location come from proxycheck.io, so the addresses you type are sent there
/// (never private ones). Use --offline to keep them on this computer.
#[derive(Parser)]
#[command(version, arg_required_else_help = true)]
struct Args {
    /// Addresses to look up
    ips: Vec<IpAddr>,

    /// Check every address in a file (one per line) against the local lists only
    #[arg(short, long, value_name = "FILE", conflicts_with_all = ["ips", "tui"])]
    file: Option<PathBuf>,

    /// Interactive view with registry, Tor and route information
    #[arg(short, long)]
    tui: bool,

    /// Print JSON
    #[arg(short, long, conflicts_with = "tui")]
    json: bool,

    /// Use only the local lists; send nothing to other services
    #[arg(short, long, conflicts_with = "update")]
    offline: bool,

    /// Download the newest lists first
    #[arg(short, long)]
    update: bool,

    /// Folder for the downloaded lists
    #[arg(long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Key for more than 100 online lookups a day
    #[arg(long, env = "PROXYCHECK_KEY", hide_env_values = true)]
    key: Option<String>,
}

fn main() -> ExitCode {
    match run(Args::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        // `vpn-detection ... | head` closes the pipe early, which is not a failure.
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::BrokenPipe) =>
        {
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("error: {error}");
            let mut cause = error.source();
            while let Some(error) = cause {
                eprintln!("  because: {error}");
                cause = error.source();
            }
            ExitCode::FAILURE
        }
    }
}

fn run(args: Args) -> Result<(), Box<dyn Error>> {
    let runtime = tokio::runtime::Runtime::new()?;
    let result = run_in(&runtime, args);
    // Do not wait for a DNS server that is still thinking.
    runtime.shutdown_background();
    result
}

fn run_in(runtime: &tokio::runtime::Runtime, args: Args) -> Result<(), Box<dyn Error>> {
    let detector = runtime.block_on(open(&args))?;
    let mut verifier = ProxyCheckVerifier::new()?;
    if let Some(key) = &args.key {
        verifier = verifier.api_key(key);
    }
    let investigator = Investigator::new()?;

    if args.tui {
        let sources = tui::Sources {
            detector,
            verifier,
            investigator,
            offline: args.offline,
        };
        return Ok(tui::run(
            runtime.handle(),
            sources,
            args.ips.first().copied(),
        )?);
    }

    let mut out = std::io::stdout().lock();
    if let Some(file) = &args.file {
        let results = detector.check_file(file)?;
        if args.json {
            writeln!(out, "{}", serde_json::to_string_pretty(&results)?)?;
            return Ok(());
        }
        for result in &results {
            let (ip, kind) = (result.ip.to_string(), result.kind.to_string());
            writeln!(out, "{ip:<40}{kind:<20}{}", result.verdict)?;
        }
        return Ok(());
    }

    let mut all = Vec::new();
    for (i, ip) in args.ips.iter().enumerate() {
        let details = if args.offline {
            detector.details_local(*ip)?
        } else {
            runtime.block_on(online_details(&detector, &verifier, &investigator, *ip))?
        };
        if args.json {
            all.push(details);
        } else {
            if i > 0 {
                writeln!(out)?;
            }
            print(&mut out, &details)?;
        }
    }
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&all)?)?;
    }
    Ok(())
}

async fn open(args: &Args) -> Result<VpnDetector, Box<dyn Error>> {
    let mut builder = VpnDetector::builder();
    if let Some(dir) = &args.data_dir {
        builder = builder.data_dir(dir);
    }
    if args.offline {
        builder = builder.offline();
    }
    // Everything but results goes to stderr, so output can be piped.
    let progress = std::io::stderr().is_terminal();
    if progress && !args.offline {
        eprint!("Loading lists (downloaded on first use)...\r");
    }
    let detector = builder.build().await;
    if progress && !args.offline {
        eprint!("{:44}\r", "");
    }
    let detector = detector?;
    if args.update {
        let report = detector.update_databases().await?;
        eprintln!(
            "Lists: {} updated, {} already current, {} failed",
            report.updated.len(),
            report.unchanged.len(),
            report.failed.len()
        );
        for failure in &report.failed {
            eprintln!("  {}: {}", failure.id, failure.error);
        }
    } else {
        let loaded = detector.databases();
        let known = default_databases()?;
        let missing = known.iter().filter(|d| !loaded.contains(&d.info().id));
        let missing = missing.count();
        if missing > 0 {
            eprintln!("Note: {missing} lists are not downloaded yet; run with --update.\n");
        }
    }
    Ok(detector)
}

pub(crate) async fn online_details(
    detector: &VpnDetector,
    verifier: &ProxyCheckVerifier,
    investigator: &Investigator,
    ip: IpAddr,
) -> Result<IpDetails, vpn_detection::Error> {
    let mut details = detector.details(ip, verifier).await?;
    if details.hostname.is_none() {
        details.hostname = investigator.hostname(ip).await;
    }
    Ok(details)
}

fn print(out: &mut impl Write, details: &IpDetails) -> std::io::Result<()> {
    if !std::io::stdout().is_terminal() || std::env::var_os("NO_COLOR").is_some() {
        return writeln!(out, "{details}");
    }
    let IpInfo { ip, .. } = details.info;
    writeln!(out, "\x1b[1mIP details for: \x1b[36m{ip}\x1b[0m")?;
    for section in details.sections() {
        writeln!(out, "\n\x1b[1m{}\x1b[0m", section.title)?;
        for (label, value) in section.rows {
            let color = match label {
                "Verdict" | "Kind" => ansi(details.kind),
                _ => "",
            };
            let label = if label.is_empty() {
                String::new()
            } else {
                format!("{label}:")
            };
            writeln!(out, "  \x1b[2m{label:<15}\x1b[0m{color}{value}\x1b[0m")?;
        }
    }
    Ok(())
}

fn ansi(kind: IpKind) -> &'static str {
    match kind {
        IpKind::Vpn | IpKind::Tor | IpKind::Proxy | IpKind::ResidentialProxy => "\x1b[31m",
        IpKind::Datacenter | IpKind::PrivateRelay => "\x1b[33m",
        IpKind::Normal | IpKind::Dns => "\x1b[32m",
        _ => "",
    }
}
