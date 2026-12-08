//! Read-only terminal inspector.

use std::io::{self, stdout};
use std::time::Duration;

use crossterm::cursor::{Hide, Show};
use crossterm::event::{self, KeyCode, KeyEvent, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::prelude::*;
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use undertow_analysis::process_tree;
use undertow_model::{Event, EventKind, Finding, RunSnapshot, RunState, sanitize_display};

#[derive(Debug, thiserror::Error)]
pub enum TuiError {
    #[error("terminal I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("terminal setup failed: {0}")]
    Setup(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Pane {
    Tree,
    Events,
    Evidence,
}

struct App<'a> {
    snapshot: &'a RunSnapshot,
    findings: &'a [Finding],
    tree: Vec<undertow_analysis::TreeRow>,
    visible: Vec<usize>,
    tree_state: ListState,
    event_state: ListState,
    focus: Pane,
    tab: Pane,
    detail_scroll: u16,
    search: String,
    search_mode: bool,
    only_selected_process: bool,
    help: bool,
    status: Option<String>,
    quit: bool,
}

impl<'a> App<'a> {
    fn new(snapshot: &'a RunSnapshot, findings: &'a [Finding]) -> Self {
        let tree = process_tree(snapshot);
        let mut app = Self {
            snapshot,
            findings,
            tree,
            visible: Vec::new(),
            tree_state: ListState::default(),
            event_state: ListState::default(),
            focus: Pane::Events,
            tab: Pane::Events,
            detail_scroll: 0,
            search: String::new(),
            search_mode: false,
            only_selected_process: false,
            help: false,
            status: None,
            quit: false,
        };
        if !app.tree.is_empty() {
            app.tree_state.select(Some(0));
        }
        app.refresh_visible();
        app
    }

    fn refresh_visible(&mut self) {
        let selected_proc = if self.only_selected_process {
            self.tree
                .get(self.tree_state.selected().unwrap_or(0))
                .map(|row| row.proc_id.clone())
        } else {
            None
        };
        let needle = self.search.to_ascii_lowercase();
        self.visible = self
            .snapshot
            .events
            .iter()
            .enumerate()
            .filter(|(_, event)| {
                if let Some(proc) = &selected_proc
                    && event.process_id != *proc
                {
                    return false;
                }
                if needle.is_empty() {
                    return true;
                }
                let haystack = format!(
                    "{} {} {} {}",
                    event.kind,
                    event.process_id,
                    event.result.errno.as_deref().unwrap_or(""),
                    describe(event)
                )
                .to_ascii_lowercase();
                haystack.contains(&needle)
            })
            .map(|(index, _)| index)
            .collect();
        if self.visible.is_empty() {
            self.event_state.select(None);
        } else {
            let selected = self
                .event_state
                .selected()
                .unwrap_or(0)
                .min(self.visible.len() - 1);
            self.event_state.select(Some(selected));
        }
    }

    fn selected_event(&self) -> Option<&'a Event> {
        let index = self.event_state.selected()?;
        let event_index = *self.visible.get(index)?;
        self.snapshot.events.get(event_index)
    }

    fn move_selection(&mut self, delta: isize) {
        match self.focus {
            Pane::Tree => {
                let len = self.tree.len();
                if len == 0 {
                    return;
                }
                move_index(&mut self.tree_state, len, delta);
                if self.only_selected_process {
                    self.refresh_visible();
                }
            }
            Pane::Events => {
                let len = self.visible.len();
                if len == 0 {
                    return;
                }
                move_index(&mut self.event_state, len, delta);
                self.detail_scroll = 0;
            }
            Pane::Evidence => {
                if delta < 0 {
                    self.detail_scroll = self.detail_scroll.saturating_sub((-delta) as u16);
                } else {
                    self.detail_scroll = self.detail_scroll.saturating_add(delta as u16);
                }
            }
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> bool {
        if key.kind != KeyEventKind::Press {
            return self.quit;
        }
        if self.search_mode {
            match key.code {
                KeyCode::Enter => {
                    self.search_mode = false;
                    self.refresh_visible();
                }
                KeyCode::Esc => {
                    self.search_mode = false;
                    self.search.clear();
                    self.refresh_visible();
                }
                KeyCode::Backspace => {
                    self.search.pop();
                }
                KeyCode::Char(ch) => self.search.push(ch),
                _ => {}
            }
            return self.quit;
        }
        if self.help {
            match key.code {
                KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => self.help = false,
                _ => {}
            }
            return self.quit;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Esc => self.quit = true,
            KeyCode::Char('?') => self.help = true,
            KeyCode::Char('/') => {
                self.search_mode = true;
                self.search.clear();
            }
            KeyCode::Char('f') => {
                self.only_selected_process = !self.only_selected_process;
                self.refresh_visible();
                self.status = Some(if self.only_selected_process {
                    "filtering events to the selected process".to_string()
                } else {
                    "process filter cleared".to_string()
                });
            }
            KeyCode::Char('e') => self.focus = Pane::Evidence,
            KeyCode::Char('t') => {
                self.focus = Pane::Tree;
                self.tab = Pane::Tree;
            }
            KeyCode::Char('v') => {
                self.focus = Pane::Events;
                self.tab = Pane::Events;
            }
            KeyCode::Char('c') => {
                self.status = Some(
                    "compare runs from the CLI: undertow compare <old-id> <new-id>".to_string(),
                );
            }
            KeyCode::Tab => {
                self.focus = match self.focus {
                    Pane::Tree => Pane::Events,
                    Pane::Events => Pane::Evidence,
                    Pane::Evidence => Pane::Tree,
                };
                self.tab = self.focus;
            }
            KeyCode::BackTab => {
                self.focus = match self.focus {
                    Pane::Tree => Pane::Evidence,
                    Pane::Events => Pane::Tree,
                    Pane::Evidence => Pane::Events,
                };
                self.tab = self.focus;
            }
            KeyCode::Left => {
                let next = match self.focus {
                    Pane::Tree => Pane::Evidence,
                    Pane::Events => Pane::Tree,
                    Pane::Evidence => Pane::Events,
                };
                self.focus = next;
                self.tab = next;
            }
            KeyCode::Right => {
                let next = match self.focus {
                    Pane::Tree => Pane::Events,
                    Pane::Events => Pane::Evidence,
                    Pane::Evidence => Pane::Tree,
                };
                self.focus = next;
                self.tab = next;
            }
            KeyCode::Down | KeyCode::Char('j') => self.move_selection(1),
            KeyCode::Up | KeyCode::Char('k') => self.move_selection(-1),
            KeyCode::PageDown => self.move_selection(10),
            KeyCode::PageUp => self.move_selection(-10),
            KeyCode::Char('g') => {
                match self.focus {
                    Pane::Tree => self.tree_state.select(Some(0)),
                    Pane::Events => self.event_state.select(Some(0)),
                    Pane::Evidence => self.detail_scroll = 0,
                }
                if self.only_selected_process {
                    self.refresh_visible();
                }
            }
            KeyCode::Char('G') => match self.focus {
                Pane::Tree => {
                    if !self.tree.is_empty() {
                        self.tree_state.select(Some(self.tree.len() - 1));
                    }
                }
                Pane::Events => {
                    if !self.visible.is_empty() {
                        self.event_state.select(Some(self.visible.len() - 1));
                    }
                }
                Pane::Evidence => self.detail_scroll = u16::MAX,
            },
            _ => {}
        }
        self.quit
    }
}

fn move_index(state: &mut ListState, len: usize, delta: isize) {
    if len == 0 {
        state.select(None);
        return;
    }
    let current = state.selected().unwrap_or(0) as isize;
    let next = (current + delta).clamp(0, (len - 1) as isize) as usize;
    state.select(Some(next));
}

pub fn run(snapshot: RunSnapshot, findings: &[Finding]) -> Result<(), TuiError> {
    enable_raw_mode()?;
    let mut out = stdout();
    execute!(out, EnterAlternateScreen, Hide)?;
    let _restore = Restore;
    let backend = CrosstermBackend::new(out);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(&snapshot, findings);
    loop {
        terminal.draw(|frame| draw(frame, &mut app))?;
        if event::poll(Duration::from_millis(200))?
            && let crossterm::event::Event::Key(key) = event::read()?
            && app.handle_key(key)
        {
            break;
        }
        if app.quit {
            break;
        }
    }
    Ok(())
}

struct Restore;

impl Drop for Restore {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(stdout(), Show, LeaveAlternateScreen);
    }
}

fn draw(frame: &mut Frame<'_>, app: &mut App<'_>) {
    let area = frame.area();
    let wide = area.width >= 110;
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);

    draw_header(frame, app, chunks[0]);
    if wide {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(28),
                Constraint::Percentage(44),
                Constraint::Percentage(28),
            ])
            .split(chunks[1]);
        draw_tree(frame, app, panes[0], true);
        draw_events(frame, app, panes[1], true);
        draw_evidence(frame, app, panes[2], true);
    } else {
        match app.tab {
            Pane::Tree => draw_tree(frame, app, chunks[1], false),
            Pane::Events => draw_events(frame, app, chunks[1], false),
            Pane::Evidence => draw_evidence(frame, app, chunks[1], false),
        }
    }
    draw_footer(frame, app, chunks[2], wide);

    if app.help {
        draw_help(frame, area);
    }
}

fn draw_header(frame: &mut Frame<'_>, app: &App<'_>, area: Rect) {
    let run = &app.snapshot.run;
    let label = run
        .label
        .as_deref()
        .map(sanitize_display)
        .unwrap_or_else(|| "unnamed".to_string());
    let status = match run.state {
        RunState::Complete => "COMPLETE",
        RunState::Incomplete => "INCOMPLETE",
        RunState::Aborted => "ABORTED",
        _ => "RUNNING",
    };
    let exit = match (run.exit_kind, run.exit_code) {
        (undertow_model::ExitKind::Exited, Some(code)) => format!("EXIT {code}"),
        (undertow_model::ExitKind::Signaled, Some(signal)) => format!("SIGNAL {signal}"),
        (undertow_model::ExitKind::ToolError, _) => "TOOL ERROR".to_string(),
        _ => "EXIT ?".to_string(),
    };
    let color = if run.state == RunState::Complete && run.exit_code == Some(0) {
        Color::Green
    } else if run.coverage.complete {
        Color::Red
    } else {
        Color::Yellow
    };
    let header = Paragraph::new(vec![
        Line::from(vec![
            Span::styled("UNDERTOW", Style::default().add_modifier(Modifier::BOLD)),
            Span::raw(format!(" / {label}")),
            Span::raw("   "),
            Span::styled(format!("{exit} | {status}"), Style::default().fg(color)),
        ]),
        Line::from(Span::styled(
            format!(
                "run {} | capture {} | events {} | dropped {}",
                run.id,
                run.capture_profile,
                app.snapshot.events.len(),
                run.dropped_count
            ),
            Style::default().add_modifier(Modifier::DIM),
        )),
    ]);
    frame.render_widget(header, area);
}

fn pane_block(title: &str, focused: bool) -> Block<'_> {
    let style = if focused {
        Style::default().fg(Color::Cyan)
    } else {
        Style::default()
    };
    Block::default()
        .borders(Borders::ALL)
        .border_style(style)
        .title(title)
}

fn draw_tree(frame: &mut Frame<'_>, app: &mut App<'_>, area: Rect, wide: bool) {
    let title = if wide { "Processes" } else { "[1] Processes" };
    let items: Vec<ListItem<'_>> = app
        .tree
        .iter()
        .map(|row| {
            let mut text = String::new();
            if row.depth > 0 {
                text.push_str(&"  ".repeat(row.depth - 1));
                text.push_str("└─ ");
            }
            text.push_str(&format!(
                "{} [{}]",
                sanitize_display(&row.exe_key),
                row.proc_id
            ));
            if let Some(code) = row.exit_code
                && code != 0
            {
                text.push_str(&format!(" exit {code}"));
            }
            let color = match row.exit_code {
                Some(0) => Color::Green,
                Some(_) => Color::Red,
                None => Color::Reset,
            };
            ListItem::new(text).style(Style::default().fg(color))
        })
        .collect();
    let list = List::new(items)
        .block(pane_block(title, app.focus == Pane::Tree))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    frame.render_stateful_widget(list, area, &mut app.tree_state);
}

fn draw_events(frame: &mut Frame<'_>, app: &mut App<'_>, area: Rect, wide: bool) {
    let title = if wide {
        "Events".to_string()
    } else {
        "[2] Events".to_string()
    };
    let title = if app.search.is_empty() {
        title
    } else {
        format!("{title} filter=\"{}\"", sanitize_display(&app.search))
    };
    let items: Vec<ListItem<'_>> = app
        .visible
        .iter()
        .filter_map(|index| app.snapshot.events.get(*index))
        .map(|event| {
            let result = if event.result.ok {
                "ok".to_string()
            } else {
                event
                    .result
                    .errno
                    .clone()
                    .unwrap_or_else(|| "failed".to_string())
            };
            let text = format!(
                "#{:<5} {:<5} {:<18} {:<9} {}",
                event.seq,
                event.process_id,
                event.kind,
                result,
                truncate(&describe(event), 70)
            );
            let style = if event.result.ok {
                Style::default()
            } else {
                Style::default().fg(Color::Red)
            };
            ListItem::new(text).style(style)
        })
        .collect();
    let list = List::new(items)
        .block(pane_block(&title, app.focus == Pane::Events))
        .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
    frame.render_stateful_widget(list, area, &mut app.event_state);
}

fn draw_evidence(frame: &mut Frame<'_>, app: &App<'_>, area: Rect, wide: bool) {
    let title = if wide {
        "Evidence".to_string()
    } else {
        "[3] Evidence".to_string()
    };
    let lines = evidence_lines(app);
    let paragraph = Paragraph::new(lines)
        .block(pane_block(&title, app.focus == Pane::Evidence))
        .wrap(Wrap { trim: true })
        .scroll((app.detail_scroll, 0));
    frame.render_widget(paragraph, area);
}

fn evidence_lines(app: &App<'_>) -> Vec<Line<'static>> {
    let mut lines: Vec<Line<'static>> = Vec::new();
    match app.selected_event() {
        Some(event) => {
            lines.push(Line::from(Span::styled(
                format!("#{} {} ({})", event.seq, event.kind, event.process_id),
                Style::default().add_modifier(Modifier::BOLD),
            )));
            let result = if event.result.ok {
                "ok".to_string()
            } else {
                event
                    .result
                    .errno
                    .clone()
                    .unwrap_or_else(|| "failed".to_string())
            };
            lines.push(Line::from(format!(
                "result {result}  coverage {}",
                event.coverage.as_str()
            )));
            if let Some(duration) = event.duration_ns {
                lines.push(Line::from(format!(
                    "duration {} ms (includes tracer overhead)",
                    duration / 1_000_000
                )));
            }
            lines.push(Line::from(""));
            let json =
                serde_json::to_string_pretty(&event.data).unwrap_or_else(|_| "null".to_string());
            for line in json.lines() {
                lines.push(Line::from(sanitize_display(line)));
            }
            let related: Vec<&Finding> = app
                .findings
                .iter()
                .filter(|finding| {
                    finding.evidence.contains(&event.seq)
                        || finding.counter_evidence.contains(&event.seq)
                })
                .collect();
            if !related.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled(
                    "FINDINGS REFERENCING THIS EVENT",
                    Style::default().add_modifier(Modifier::BOLD),
                )));
                for finding in related {
                    let counter = finding.counter_evidence.contains(&event.seq);
                    lines.push(Line::from(format!(
                        "[{}] {}{}",
                        finding.severity.as_str(),
                        finding.rule_id,
                        if counter { " (counter-evidence)" } else { "" }
                    )));
                    lines.push(Line::from(sanitize_display(&finding.title)));
                }
            }
        }
        None => {
            lines.push(Line::from("No event selected."));
        }
    }
    if !app.findings.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("ALL FINDINGS ({})", app.findings.len()),
            Style::default().add_modifier(Modifier::BOLD),
        )));
        for finding in app.findings.iter().take(20) {
            lines.push(Line::from(format!(
                "[{}] {}",
                finding.severity.as_str(),
                finding.rule_id
            )));
        }
    }
    lines
}

fn draw_footer(frame: &mut Frame<'_>, app: &App<'_>, area: Rect, wide: bool) {
    let tabs = if wide {
        String::new()
    } else {
        format!(
            "[1]Tree {} [2]Events {} [3]Evidence   ",
            marker(app.tab == Pane::Tree),
            marker(app.tab == Pane::Events)
        )
    };
    let search = if app.search_mode {
        format!("/{}", sanitize_display(&app.search))
    } else if !app.search.is_empty() {
        format!("filter=\"{}\"  ", sanitize_display(&app.search))
    } else {
        String::new()
    };
    let status = app
        .status
        .as_deref()
        .map(|value| format!("{}  ", sanitize_display(value)))
        .unwrap_or_default();
    let keys = if app.search_mode {
        "type to filter  Enter apply  Esc cancel"
    } else {
        "[?]help [/]search [f]process [Tab]pane [j/k]move [q]quit"
    };
    let line = format!("{tabs}{search}{status}{keys}");
    let style = if app.snapshot.run.coverage.complete {
        Style::default()
    } else {
        Style::default().fg(Color::Yellow)
    };
    frame.render_widget(Paragraph::new(line).style(style), area);
}

fn marker(active: bool) -> &'static str {
    if active { "*" } else { " " }
}

fn draw_help(frame: &mut Frame<'_>, area: Rect) {
    let popup = centered(area, 64, 18);
    frame.render_widget(Clear, popup);
    let text = vec![
        Line::from(Span::styled(
            "UNDERTOW INSPECTOR - KEYS",
            Style::default().add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("?         toggle this help"),
        Line::from("q / Esc   quit"),
        Line::from("Tab       next pane (or tab, when narrow)"),
        Line::from("1 2 3     tree / events / evidence (narrow)"),
        Line::from("j k       move selection; scroll evidence"),
        Line::from("g G       top / bottom"),
        Line::from("/         filter events"),
        Line::from("f         filter to the selected process"),
        Line::from("e         focus evidence"),
        Line::from("c         compare hint (CLI)"),
        Line::from(""),
        Line::from("Read-only. No shell input is forwarded."),
        Line::from("Status labels are always textual, never color-only."),
    ];
    let paragraph = Paragraph::new(text)
        .block(Block::default().borders(Borders::ALL).title("Help"))
        .wrap(Wrap { trim: true });
    frame.render_widget(paragraph, popup);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect {
        x: area.x + (area.width.saturating_sub(width)) / 2,
        y: area.y + (area.height.saturating_sub(height)) / 2,
        width,
        height,
    }
}

fn describe(event: &Event) -> String {
    let text = serde_json::to_string(&event.data).unwrap_or_else(|_| "null".to_string());
    match event.kind {
        EventKind::FileOpen
        | EventKind::FileStat
        | EventKind::FileUnlink
        | EventKind::DirCreate
        | EventKind::DirRemove
        | EventKind::DirChange => {
            serde_json::from_value::<undertow_model::FileOpenData>(event.data.clone())
                .map(|data| data.path)
                .or_else(|_| {
                    serde_json::from_value::<undertow_model::PathData>(event.data.clone())
                        .map(|data| data.path)
                })
                .unwrap_or(text)
        }
        EventKind::ProcessExec => {
            serde_json::from_value::<undertow_model::ExecData>(event.data.clone())
                .map(|data| data.exe_key)
                .unwrap_or(text)
        }
        EventKind::ProcessExit => {
            serde_json::from_value::<undertow_model::ExitData>(event.data.clone())
                .map(|data| {
                    data.signal
                        .map(|signal| format!("signal {signal}"))
                        .unwrap_or_else(|| format!("exit {}", data.code))
                })
                .unwrap_or(text)
        }
        _ => text,
    }
}

fn truncate(value: &str, max: usize) -> String {
    if value.chars().count() <= max {
        return value.to_string();
    }
    value
        .chars()
        .take(max.saturating_sub(3))
        .collect::<String>()
        + "..."
}

/// Exposed for snapshot tests that render into a TestBackend.
#[cfg(test)]
fn render_for_test(app: &mut App<'_>, width: u16, height: u16) -> String {
    use ratatui::backend::TestBackend;
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| draw(frame, app)).unwrap();
    let buffer = terminal.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use undertow_model::{
        CaptureProfile, Coverage, CoverageSummary, Event, ExitKind, PathResolution, ProcId, RunId,
        RunRecord, SCHEMA_VERSION, SyscallResult,
    };

    fn snapshot() -> RunSnapshot {
        let run = RunRecord {
            schema_version: SCHEMA_VERSION,
            id: RunId::new("r-test"),
            label: Some("broken".into()),
            started_at: 1_700_000_000_000,
            completed_at: Some(1_700_000_000_500),
            state: RunState::Complete,
            exit_kind: ExitKind::Exited,
            exit_code: Some(2),
            capture_profile: CaptureProfile::Workspace,
            coverage: CoverageSummary::complete(),
            dropped_count: 0,
        };
        let events = vec![
            Event {
                schema_version: SCHEMA_VERSION,
                run_id: run.id.clone(),
                seq: 1,
                mono_ns: 100,
                process_id: ProcId::new("p-1"),
                kind: EventKind::ProcessExec,
                result: SyscallResult::ok(),
                data: serde_json::json!({
                    "exe_key": "sh",
                    "path": "sh",
                    "resolution": "workspace_relative",
                    "argv_count": 2
                }),
                coverage: Coverage::Observed,
                duration_ns: None,
            },
            Event {
                schema_version: SCHEMA_VERSION,
                run_id: run.id.clone(),
                seq: 2,
                mono_ns: 200,
                process_id: ProcId::new("p-1"),
                kind: EventKind::FileOpen,
                result: SyscallResult::errno("ENOENT"),
                data: serde_json::json!({
                    "path": "config.toml",
                    "resolution": "workspace_relative",
                    "flags": ["RDONLY"],
                    "truncated": false
                }),
                coverage: Coverage::Observed,
                duration_ns: Some(1_000_000),
            },
        ];
        RunSnapshot {
            run,
            processes: Vec::new(),
            events,
        }
    }

    #[test]
    fn renders_wide_and_narrow_without_panicking() {
        let snap = snapshot();
        let findings = Vec::new();
        let mut app = App::new(&snap, &findings);
        let wide = render_for_test(&mut app, 120, 40);
        assert!(wide.contains("UNDERTOW / broken"));
        assert!(wide.contains("EXIT 2"));
        assert!(wide.contains("COMPLETE"));
        let narrow = render_for_test(&mut app, 80, 24);
        assert!(narrow.contains("[2] Events"));
    }

    #[test]
    fn search_and_selection_are_pure() {
        let snap = snapshot();
        let findings = Vec::new();
        let mut app = App::new(&snap, &findings);
        app.search = "enoent".into();
        app.refresh_visible();
        assert_eq!(app.visible.len(), 1);
        app.handle_key(KeyEvent::new(
            KeyCode::Char('?'),
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(app.help);
        app.handle_key(KeyEvent::new(
            KeyCode::Esc,
            crossterm::event::KeyModifiers::NONE,
        ));
        assert!(!app.help);
        assert!(app.selected_event().is_some());
        assert_eq!(app.selected_event().unwrap().data["path"], "config.toml");
        assert_eq!(
            PathResolution::WorkspaceRelative.as_str(),
            "workspace_relative"
        );
    }
}
