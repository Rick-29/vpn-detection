//! Interactive view. Each tab is filled by its own background task.

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

use ratatui::Frame;
use ratatui::crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Tabs, Wrap};
use tokio::runtime::Handle;
use tokio::task::JoinSet;
use vpn_detection::{
    Hop, Investigator, IpDetails, IpKind, ProxyCheckVerifier, Registration, TorRelay, VpnDetector,
};

const TABS: [&str; 4] = ["Overview", "Registration", "Tor", "Route"];
const LABEL: Style = Style::new().fg(Color::DarkGray);
const TITLE: Style = Style::new().add_modifier(Modifier::BOLD);

pub struct Sources {
    pub detector: VpnDetector,
    pub verifier: ProxyCheckVerifier,
    pub investigator: Investigator,
    pub offline: bool,
}

/// Something a background task found.
enum Found {
    Details(Box<Result<IpDetails, String>>),
    Registration(Result<Registration, String>),
    Tor(Result<Tor, String>),
    Hop(Hop, Option<IpKind>),
    HopName(u32, String),
    RouteDone(Result<(), String>),
}

#[derive(Default)]
struct Tor {
    relays: Vec<TorRelay>,
    family: Vec<TorRelay>,
}

struct HopRow {
    hop: Hop,
    kind: Option<IpKind>,
    name: Option<String>,
}

/// Everything on screen. `None` means still loading.
#[derive(Default)]
struct App {
    input: String,
    editing: bool,
    message: Option<String>,
    offline: bool,
    ip: Option<IpAddr>,
    tab: usize,
    scroll: u16,
    details: Option<Result<IpDetails, String>>,
    registration: Option<Result<Registration, String>>,
    tor: Option<Result<Tor, String>>,
    hops: BTreeMap<u32, HopRow>,
    route: Option<Result<(), String>>,
}

enum Action {
    None,
    Quit,
    Lookup(IpAddr),
}

pub fn run(handle: &Handle, sources: Sources, ip: Option<IpAddr>) -> io::Result<()> {
    let sources = Arc::new(sources);
    let mut app = App {
        offline: sources.offline,
        editing: ip.is_none(),
        ..App::default()
    };
    // Dropping the tasks of the previous address stops them, and with the channel
    // replaced too, late results cannot end up under the wrong address.
    let mut work = ip.map(|ip| {
        app.start(ip);
        spawn(handle, &sources, ip)
    });

    let mut terminal = ratatui::try_init()?;
    let result = loop {
        if let Some((found, _)) = &work {
            while let Ok(found) = found.try_recv() {
                app.receive(found);
            }
        }
        if let Err(error) = terminal.draw(|frame| app.draw(frame)) {
            break Err(error);
        }
        match next_key() {
            Ok(Some(key)) => match app.key(key) {
                Action::None => {}
                Action::Quit => break Ok(()),
                Action::Lookup(ip) => {
                    app.start(ip);
                    work = Some(spawn(handle, &sources, ip));
                }
            },
            Ok(None) => {}
            Err(error) => break Err(error),
        }
    };
    ratatui::restore();
    result
}

fn next_key() -> io::Result<Option<KeyEvent>> {
    if !event::poll(Duration::from_millis(80))? {
        return Ok(None);
    }
    Ok(match event::read()? {
        // Windows also reports releases.
        Event::Key(key) if key.kind != KeyEventKind::Release => Some(key),
        _ => None,
    })
}

fn spawn(handle: &Handle, sources: &Arc<Sources>, ip: IpAddr) -> (Receiver<Found>, JoinSet<()>) {
    let (send, receive) = channel();
    let mut tasks = JoinSet::new();
    let run = |s: &Arc<Sources>| (Arc::clone(s), send.clone());

    let (s, tx) = run(sources);
    tasks.spawn_on(
        async move {
            let details = if s.offline {
                s.detector.details_local(ip)
            } else {
                super::online_details(&s.detector, &s.verifier, &s.investigator, ip).await
            };
            let _ = tx.send(Found::Details(Box::new(details.map_err(|e| e.to_string()))));
        },
        handle,
    );
    if sources.offline {
        return (receive, tasks);
    }
    let (s, tx) = run(sources);
    tasks.spawn_on(
        async move {
            let found = s.investigator.registration(ip).await;
            let _ = tx.send(Found::Registration(found.map_err(|e| e.to_string())));
        },
        handle,
    );
    let (s, tx) = run(sources);
    tasks.spawn_on(
        async move {
            let found = tor(&s.investigator, ip).await;
            let _ = tx.send(Found::Tor(found.map_err(|e| e.to_string())));
        },
        handle,
    );
    let (s, tx) = run(sources);
    tasks.spawn_on(route(s, tx, ip), handle);
    (receive, tasks)
}

async fn tor(investigator: &Investigator, ip: IpAddr) -> Result<Tor, vpn_detection::OnlineError> {
    let relays = investigator.tor_relays(ip).await?;
    let family = match relays.first() {
        Some(relay) => investigator.tor_family(relay).await?,
        None => Vec::new(),
    };
    Ok(Tor { relays, family })
}

async fn route(s: Arc<Sources>, tx: Sender<Found>, ip: IpAddr) {
    let mut names = JoinSet::new();
    let done = s
        .investigator
        .trace_route(ip, |hop| {
            let kind = hop.address.map(|ip| s.detector.kind(ip));
            if let Some(address) = hop.address {
                let (s, tx, number) = (Arc::clone(&s), tx.clone(), hop.number);
                names.spawn(async move {
                    if let Some(name) = s.investigator.hostname(address).await {
                        let _ = tx.send(Found::HopName(number, name));
                    }
                });
            }
            let _ = tx.send(Found::Hop(hop, kind));
        })
        .await;
    while names.join_next().await.is_some() {}
    let _ = tx.send(Found::RouteDone(done.map_err(|e| e.to_string())));
}

impl App {
    fn start(&mut self, ip: IpAddr) {
        *self = Self {
            input: ip.to_string(),
            ip: Some(ip),
            tab: self.tab,
            offline: self.offline,
            ..Self::default()
        };
    }

    fn receive(&mut self, found: Found) {
        match found {
            Found::Details(details) => self.details = Some(*details),
            Found::Registration(found) => self.registration = Some(found),
            Found::Tor(found) => self.tor = Some(found),
            Found::Hop(hop, kind) => {
                let name = None;
                self.hops.insert(hop.number, HopRow { hop, kind, name });
            }
            Found::HopName(number, name) => {
                if let Some(row) = self.hops.get_mut(&number) {
                    row.name = Some(name);
                }
            }
            Found::RouteDone(result) => self.route = Some(result),
        }
    }

    fn key(&mut self, key: KeyEvent) -> Action {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return Action::Quit;
        }
        if self.editing {
            match key.code {
                KeyCode::Enter => match self.input.trim().parse() {
                    Ok(ip) => return Action::Lookup(ip),
                    Err(_) => self.message = Some("That is not an IP address".to_owned()),
                },
                KeyCode::Esc if self.ip.is_none() => return Action::Quit,
                KeyCode::Esc => {
                    self.editing = false;
                    self.message = None;
                    self.input = self.ip.map(|ip| ip.to_string()).unwrap_or_default();
                }
                KeyCode::Backspace => {
                    self.input.pop();
                }
                KeyCode::Char(c) if self.input.len() < 60 => self.input.push(c),
                _ => {}
            }
            return Action::None;
        }
        let tab = self.tab;
        match key.code {
            KeyCode::Char('q') | KeyCode::Esc => return Action::Quit,
            KeyCode::Char('/' | 'i') => {
                self.editing = true;
                self.input.clear();
            }
            KeyCode::Char('r') => return self.ip.map_or(Action::None, Action::Lookup),
            KeyCode::Tab | KeyCode::Right => self.tab = (tab + 1) % TABS.len(),
            KeyCode::BackTab | KeyCode::Left => self.tab = (tab + TABS.len() - 1) % TABS.len(),
            KeyCode::Char(c @ '1'..='4') => self.tab = c as usize - '1' as usize,
            KeyCode::Down | KeyCode::Char('j') => self.scroll = self.scroll.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => self.scroll = self.scroll.saturating_sub(1),
            _ => {}
        }
        if self.tab != tab {
            self.scroll = 0;
        }
        Action::None
    }

    fn draw(&mut self, frame: &mut Frame) {
        let [input, tabs, body, help] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Length(1),
            Constraint::Min(1),
            Constraint::Length(1),
        ])
        .areas(frame.area());

        let border = if self.editing {
            Color::Cyan
        } else {
            Color::DarkGray
        };
        let cursor = if self.editing { "▏" } else { "" };
        frame.render_widget(
            Paragraph::new(format!("{}{cursor}", self.input)).block(
                Block::bordered()
                    .title(" IP address ")
                    .border_style(Style::new().fg(border)),
            ),
            input,
        );
        frame.render_widget(
            Tabs::new(
                TABS.iter()
                    .enumerate()
                    .map(|(i, t)| format!("{} {t}", i + 1)),
            )
            .select(self.tab)
            .highlight_style(Style::new().fg(Color::Black).bg(Color::Cyan)),
            tabs,
        );

        let lines = self.lines();
        // Wrapped lines can need more rows, so this only stops scrolling far past the end.
        let last = u16::try_from(lines.len())
            .unwrap_or(u16::MAX)
            .saturating_sub(1);
        self.scroll = self.scroll.min(last);
        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .scroll((self.scroll, 0))
                .block(Block::bordered().border_style(Style::new().fg(Color::DarkGray))),
            body,
        );
        let help_line = match (&self.message, self.editing) {
            (Some(message), _) => Line::styled(message.clone(), Style::new().fg(Color::Red)),
            (None, true) => Line::styled(" Enter look up   Esc cancel", LABEL),
            (None, false) => Line::styled(
                " / new address   Tab or 1-4 switch   ↑↓ scroll   r reload   q quit",
                LABEL,
            ),
        };
        frame.render_widget(help_line, help);
    }

    fn lines(&self) -> Vec<Line<'static>> {
        if self.ip.is_none() {
            return vec![Line::from("Type an address above and press Enter.")];
        }
        if self.offline && self.tab != 0 {
            return vec![Line::from("Not available with --offline.")];
        }
        match self.tab {
            0 => shown(&self.details, overview),
            1 => shown(&self.registration, registration),
            2 => shown(&self.tor, tor_lines),
            _ => self.route_lines(),
        }
    }

    fn route_lines(&self) -> Vec<Line<'static>> {
        let mut lines = vec![
            note("Routers between this computer and the address. It ends at the server you see,"),
            note("not at a person using it. \"no answer\" is normal: many routers stay silent."),
            Line::default(),
        ];
        for row in self.hops.values() {
            let time = row.hop.rtt.map_or(String::new(), |t| {
                format!("{:.0} ms", t.as_secs_f64() * 1000.0)
            });
            let mut spans = vec![Span::styled(
                format!("{:>3}  {time:>7}  ", row.hop.number),
                LABEL,
            )];
            match row.hop.address {
                Some(ip) => spans.push(Span::raw(format!("{ip:<18}"))),
                None => spans.push(Span::styled("no answer", LABEL)),
            }
            if let Some(kind) = row.kind
                && !matches!(kind, IpKind::Normal | IpKind::Unknown)
            {
                spans.push(Span::styled(format!(" {kind} "), color(kind)));
            }
            spans.extend(row.name.clone().map(|n| Span::raw(format!(" {n}"))));
            lines.push(Line::from(spans));
        }
        lines.push(match &self.route {
            None => Line::styled("  tracing...", LABEL),
            Some(Ok(())) => Line::styled("  done", LABEL),
            Some(Err(e)) => failed(&format!("could not trace the route: {e}")),
        });
        lines
    }
}

fn shown<T>(
    found: &Option<Result<T, String>>,
    show: impl Fn(&T) -> Vec<Line<'static>>,
) -> Vec<Line<'static>> {
    match found {
        None => vec![Line::styled("loading...", LABEL)],
        Some(Ok(found)) => show(found),
        Some(Err(error)) => vec![failed(error)],
    }
}

fn failed(error: &str) -> Line<'static> {
    Line::styled(error.to_owned(), Style::new().fg(Color::Red))
}

fn note(text: &'static str) -> Line<'static> {
    Line::styled(text, LABEL)
}

fn row(label: &str, value: String, style: Style) -> Line<'static> {
    let label = if label.is_empty() {
        String::new()
    } else {
        format!("{label}:")
    };
    Line::from(vec![
        Span::styled(format!("  {label:<15}"), LABEL),
        Span::styled(value, style),
    ])
}

fn color(kind: IpKind) -> Style {
    Style::new().fg(match kind {
        IpKind::Vpn | IpKind::Tor | IpKind::Proxy | IpKind::ResidentialProxy => Color::Red,
        IpKind::Datacenter | IpKind::PrivateRelay => Color::Yellow,
        IpKind::Normal | IpKind::Dns => Color::Green,
        _ => Color::Reset,
    })
}

fn overview(details: &IpDetails) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    for section in details.sections() {
        lines.push(Line::styled(section.title, TITLE));
        for (label, value) in section.rows {
            let style = match label {
                "Verdict" | "Kind" => color(details.kind),
                _ => Style::new(),
            };
            lines.push(row(label, value, style));
        }
        lines.push(Line::default());
    }
    lines
}

fn rows<const N: usize>(rows: [(&str, Option<String>); N]) -> impl Iterator<Item = Line<'static>> {
    rows.map(|(label, value)| value.map(|v| row(label, v, Style::new())))
        .into_iter()
        .flatten()
}

fn registration(found: &Registration) -> Vec<Line<'static>> {
    let found = found.clone();
    let mut lines = vec![Line::styled("Registry entry", TITLE)];
    lines.extend(rows([
        ("Name", found.name),
        ("Range", found.range),
        ("Holder", found.organization),
        ("Country", found.country),
        ("Registered", found.registered),
        ("Changed", found.changed),
        ("Report abuse", found.abuse_email),
        ("Registry", found.registry),
    ]));
    lines
}

fn tor_lines(tor: &Tor) -> Vec<Line<'static>> {
    if tor.relays.is_empty() {
        return vec![Line::from("Not a Tor relay (now or in the last week).")];
    }
    let mut lines = vec![
        note("You see the last of three relays. It only knows the one before it, and that is not"),
        note("published, so the chain cannot be followed back. This is what is public:"),
    ];
    for relay in tor.relays.clone() {
        lines.push(Line::default());
        lines.push(Line::styled(relay.nickname, TITLE));
        let state = if relay.running { "running" } else { "offline" };
        lines.extend(rows([
            ("State", Some(state.to_owned())),
            ("Roles", Some(relay.flags.join(", "))),
            ("Addresses", Some(relay.addresses.join(", "))),
            ("Network", relay.network),
            ("Country", relay.country),
            ("Contact", relay.contact),
            ("First seen", relay.first_seen),
            ("Last seen", relay.last_seen),
            (
                "Bandwidth",
                relay
                    .bandwidth
                    .map(|b| format!("{:.1} MB/s", b as f64 / 1e6)),
            ),
            ("Fingerprint", Some(relay.fingerprint)),
        ]));
    }
    let others: Vec<_> = tor
        .family
        .iter()
        .filter(|f| !tor.relays.iter().any(|r| r.fingerprint == f.fingerprint))
        .collect();
    if !others.is_empty() {
        lines.push(Line::default());
        lines.push(Line::styled("Other relays by the same operator", TITLE));
        for relay in others {
            let address = relay.addresses.first().cloned().unwrap_or_default();
            let exit = if relay.is_exit() { "exit" } else { "" };
            let country = relay.country.clone().unwrap_or_default();
            lines.push(Line::from(format!(
                "  {:<20}{address:<26}{exit:<6}{country}",
                relay.nickname
            )));
        }
    }
    lines
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    fn screen(app: &mut App) -> String {
        let mut terminal = Terminal::new(TestBackend::new(100, 24)).unwrap();
        terminal.draw(|frame| app.draw(frame)).unwrap();
        terminal.backend().to_string()
    }

    fn press(app: &mut App, code: KeyCode) -> Action {
        app.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn typing_an_address_looks_it_up() {
        let mut app = App {
            editing: true,
            ..App::default()
        };
        for c in "1.1.1".chars() {
            press(&mut app, KeyCode::Char(c));
        }
        assert!(matches!(press(&mut app, KeyCode::Enter), Action::None));
        assert!(screen(&mut app).contains("not an IP address"));
        press(&mut app, KeyCode::Char('.'));
        press(&mut app, KeyCode::Char('q')); // text while editing, not "quit"
        press(&mut app, KeyCode::Backspace);
        press(&mut app, KeyCode::Char('1'));
        let Action::Lookup(ip) = press(&mut app, KeyCode::Enter) else {
            panic!("no lookup");
        };
        app.start(ip);
        assert!(!app.editing && screen(&mut app).contains("loading"));
        assert!(matches!(press(&mut app, KeyCode::Char('q')), Action::Quit));
    }

    #[test]
    fn tabs_show_results_and_errors() {
        let mut app = App::default();
        app.start("185.56.201.37".parse().unwrap());
        app.receive(Found::Registration(Err("status 500".into())));
        press(&mut app, KeyCode::Tab);
        assert!(screen(&mut app).contains("status 500"));

        app.receive(Found::Tor(Ok(Tor::default())));
        press(&mut app, KeyCode::Tab);
        assert!(screen(&mut app).contains("Not a Tor relay"));

        press(&mut app, KeyCode::Char('4'));
        assert!(screen(&mut app).contains("tracing..."));
        app.receive(Found::RouteDone(Err("program not found".into())));
        assert!(screen(&mut app).contains("could not trace the route"));

        // Scrolling cannot run away, and switching wraps around.
        for _ in 0..500 {
            press(&mut app, KeyCode::Down);
        }
        screen(&mut app);
        assert!(app.scroll < 10);
        press(&mut app, KeyCode::Right);
        assert_eq!((app.tab, app.scroll), (0, 0));
        press(&mut app, KeyCode::Left);
        assert_eq!(app.tab, 3);
    }

    #[test]
    fn small_terminals_do_not_crash() {
        for (width, height) in [(1, 1), (10, 3), (30, 8)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            terminal.draw(|frame| App::default().draw(frame)).unwrap();
        }
    }

    /// `cargo test --all-features --bin vpn-detection -- --ignored --nocapture`
    #[test]
    #[ignore = "needs network access; prints every tab for a Tor exit"]
    fn live() {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let ip = std::env::var("IP")
            .unwrap_or("185.56.201.37".into())
            .parse()
            .unwrap();
        let detector = runtime.block_on(VpnDetector::new()).unwrap();
        let sources = Arc::new(Sources {
            detector,
            verifier: ProxyCheckVerifier::new().unwrap(),
            investigator: Investigator::new().unwrap(),
            offline: false,
        });
        let mut app = App::default();
        app.start(ip);
        let (found, _tasks) = spawn(runtime.handle(), &sources, ip);
        while app.route.is_none()
            || app.tor.is_none()
            || app.registration.is_none()
            || app.details.is_none()
        {
            app.receive(found.recv_timeout(Duration::from_secs(60)).unwrap());
        }
        for tab in 0..TABS.len() {
            app.tab = tab;
            println!("{}", screen(&mut app));
        }
        runtime.shutdown_background();
    }
}
