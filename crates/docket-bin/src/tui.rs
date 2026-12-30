mod detail;
mod input;
mod render;

use std::borrow::Cow;
use std::cell::Cell;
use std::io;
use std::sync::Arc;

use crossterm::cursor::Show;
use crossterm::event::{self, Event};
use crossterm::execute;
use crossterm::terminal::{EnterAlternateScreen, enable_raw_mode};
use docket_gateway::{AgentReadGateway, Gateway};
use docket_index::{IndexChangeToken, IndexStats, ReadOnlySqliteIndex, SearchHit, SearchQuery};
use docket_spec::UntrustedFramePage;
use docket_vault::{AgeSanitizedKeyRing, SanitizedVaultReader};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::text::{Line, Span};

pub use input::Refresh;
pub use render::render_app;

use crate::terminal_field as clean;
use render::ALERT;

type Reader<V> = AgentReadGateway<ReadOnlySqliteIndex, V, AgeSanitizedKeyRing>;
// One extra hit detects a following page without a separate count query.
const CASE_PAGE_SIZE: u32 = 50;
const ONBOARDING: &str = "No cases indexed yet. Run docket collect or docket sync to add a case.";

/// Exclusive interaction mode for the terminal explorer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UiMode {
    Normal,
    Searching {
        previous_query: String,
        previous_selected: usize,
        previous_result_offset: u32,
        previous_tab: DetailTab,
        edited: bool,
    },
    Help,
    Quitting,
}

/// Available detail views. GC is evaluated only while its tab is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    Card,
    Outline,
    Events,
    GcDryRun,
    Blob,
}

impl DetailTab {
    const ALL: [Self; 5] = [
        Self::Card,
        Self::Outline,
        Self::Events,
        Self::GcDryRun,
        Self::Blob,
    ];

    fn index(self) -> usize {
        match self {
            Self::Card => 0,
            Self::Outline => 1,
            Self::Events => 2,
            Self::GcDryRun => 3,
            Self::Blob => 4,
        }
    }
}

#[derive(Debug)]
enum DetailState {
    Onboarding,
    EmptySearch,
    Error(String),
    GcPreview(Vec<Line<'static>>),
    Card {
        caption: String,
        lines: Vec<Line<'static>>,
    },
    Paged {
        caption: String,
        lines: Vec<Line<'static>>,
        page: UntrustedFramePage,
    },
    Blob {
        caption: String,
        lines: Vec<Line<'static>>,
        page: UntrustedFramePage,
        blob_count: usize,
    },
}

impl DetailState {
    fn lines(&self) -> Cow<'_, [Line<'static>]> {
        match self {
            Self::Onboarding => Cow::Owned(vec![Line::from(ONBOARDING)]),
            Self::EmptySearch => Cow::Owned(vec![Line::from("No matching searchable cases.")]),
            Self::Error(msg) => Cow::Owned(vec![Line::from(Span::styled(clean(msg), ALERT))]),
            Self::GcPreview(lines)
            | Self::Card { lines, .. }
            | Self::Paged { lines, .. }
            | Self::Blob { lines, .. } => Cow::Borrowed(lines),
        }
    }

    fn caption(&self) -> &str {
        match self {
            Self::Error(_) => "Error",
            Self::GcPreview(_) => "GC preview",
            Self::Card { caption, .. }
            | Self::Paged { caption, .. }
            | Self::Blob { caption, .. } => caption,
            Self::Onboarding | Self::EmptySearch => "",
        }
    }

    fn page(&self) -> Option<&UntrustedFramePage> {
        match self {
            Self::Paged { page, .. } | Self::Blob { page, .. } => Some(page),
            Self::Onboarding
            | Self::EmptySearch
            | Self::Error(_)
            | Self::GcPreview(_)
            | Self::Card { .. } => None,
        }
    }

    fn blob_count(&self) -> usize {
        match self {
            Self::Blob { blob_count, .. } => *blob_count,
            Self::Onboarding
            | Self::EmptySearch
            | Self::Error(_)
            | Self::GcPreview(_)
            | Self::Card { .. }
            | Self::Paged { .. } => 0,
        }
    }

    fn is_error(&self) -> bool {
        matches!(self, Self::Error(_))
    }
}

/// Interactive explorer state, separate from terminal I/O and network requests.
#[derive(Debug)]
pub struct TuiApp {
    pub query: String,
    pub mode: UiMode,
    pub tab: DetailTab,
    pub selected: usize,
    pub hits: Vec<SearchHit>,
    pub stats: IndexStats,
    index_token: Option<IndexChangeToken>,
    repo: Option<String>,
    result_offset: u32,
    more_results: bool,
    detail: DetailState,
    scroll: Cell<usize>,
    max_scroll: Cell<usize>,
    viewport: Cell<usize>,
    offset: u32,
    blob: usize,
}

impl TuiApp {
    /// Seed the renderer. The first gateway refresh replaces unversioned results
    /// with a fresh authorized page before loading the selection.
    #[must_use]
    pub fn new(stats: IndexStats, hits: Vec<SearchHit>) -> Self {
        let mut app = Self {
            query: String::new(),
            mode: UiMode::Normal,
            tab: DetailTab::Card,
            selected: 0,
            hits: Vec::new(),
            stats,
            index_token: None,
            repo: None,
            result_offset: 0,
            more_results: false,
            detail: DetailState::Onboarding,
            scroll: Cell::new(0),
            max_scroll: Cell::new(0),
            viewport: Cell::new(1),
            offset: 0,
            blob: 0,
        };
        app.set_hits(hits);
        app
    }

    fn set_hits(&mut self, mut hits: Vec<SearchHit>) {
        self.more_results = hits.len() > CASE_PAGE_SIZE as usize;
        hits.truncate(CASE_PAGE_SIZE as usize);
        self.hits = hits;
        self.selected = self.selected.min(self.hits.len().saturating_sub(1));
    }

    /// True while typing into the search bar.
    #[must_use]
    pub fn is_searching(&self) -> bool {
        matches!(self.mode, UiMode::Searching { .. })
    }

    /// True while the help overlay is visible.
    #[must_use]
    pub fn is_help(&self) -> bool {
        matches!(self.mode, UiMode::Help)
    }

    /// True once the user requested exit.
    #[must_use]
    pub fn should_quit(&self) -> bool {
        matches!(self.mode, UiMode::Quitting)
    }

    /// The visible case under the cursor.
    #[must_use]
    pub fn selected_hit(&self) -> Option<&SearchHit> {
        self.hits.get(self.selected)
    }

    /// Vertical position in rendered rows, after wrapping for this terminal.
    #[must_use]
    pub fn scroll(&self) -> usize {
        self.scroll.get()
    }

    fn search_error(&mut self, message: &str) {
        self.index_token = None;
        self.hits.clear();
        self.more_results = false;
        self.result_offset = 0;
        self.selected = 0;
        self.offset = 0;
        self.blob = 0;
        self.scroll.set(0);
        self.max_scroll.set(0);
        if let UiMode::Searching { edited, .. } = &mut self.mode {
            *edited = true;
        }
        self.detail = DetailState::Error(message.into());
    }

    /// Check cached rows on every interaction, including a redraw without a key.
    pub async fn refresh<V: SanitizedVaultReader + 'static>(
        &mut self,
        reader: &Reader<V>,
        action: Refresh,
    ) {
        const UNREADABLE: &str = "Cannot verify the index. Quit and reopen the explorer.";
        let changed = if self.is_searching() {
            "Index changed. Edit the search or press Esc to go back."
        } else {
            "Index changed. Press r to reload."
        };
        if self.should_quit() {
            return;
        }
        let Ok(before) = reader.index().change_token() else {
            self.search_error(UNREADABLE);
            return;
        };
        let search = matches!(action, Refresh::Search | Refresh::Reload);
        if !search && self.index_token.is_some_and(|token| token != before) {
            // A different case may now occupy the selected row. Never open it on stale Enter.
            self.search_error(changed);
            return;
        }
        if action == Refresh::None && (self.index_token.is_some() || self.hits.is_empty()) {
            return;
        }
        if self.index_token != Some(before) || action == Refresh::Reload {
            let Ok(stats) = reader.index().stats() else {
                self.search_error("Unable to reload archive statistics.");
                return;
            };
            self.stats = stats;
        }
        if search || self.index_token.is_none() {
            let seed = self
                .selected_hit()
                .filter(|_| !search)
                .map(|h| (h.case_id.clone(), h.revision));
            if let Err(message) = self.fetch_page(reader) {
                self.search_error(message);
                return;
            }
            if let Some((id, revision)) = seed
                && !self
                    .selected_hit()
                    .is_some_and(|h| h.case_id == id && h.revision == revision)
            {
                self.search_error(changed);
                return;
            }
        }
        self.scroll.set(0);
        self.max_scroll.set(0);
        self.detail = detail::load(self, reader)
            .await
            .unwrap_or_else(DetailState::Error);
        match reader.index().change_token() {
            Ok(after) if after == before => self.index_token = Some(after),
            Ok(_) => self.search_error(changed),
            Err(_) => self.search_error(UNREADABLE),
        }
    }

    /// Fetch one window of matches. A changed index can invalidate the saved page.
    fn fetch_page<V: SanitizedVaultReader + 'static>(
        &mut self,
        reader: &Reader<V>,
    ) -> Result<(), &'static str> {
        let mut query = SearchQuery {
            query: self.query.clone(),
            repo_id: self.repo.clone(),
            offset: self.result_offset,
            limit: CASE_PAGE_SIZE + 1,
            ..SearchQuery::default()
        };
        let mut result = reader.search_cases(&query);
        if self.result_offset != 0 && result.as_ref().is_ok_and(Vec::is_empty) {
            self.result_offset = 0;
            self.selected = 0;
            query.offset = 0;
            result = reader.search_cases(&query);
        }
        self.set_hits(result.map_err(|_| "Search failed. Edit the query or reload the index.")?);
        Ok(())
    }

    /// Search the current index and load the selected detail.
    pub async fn refresh_from_gateway<V: SanitizedVaultReader + 'static>(
        &mut self,
        reader: &Reader<V>,
    ) {
        self.refresh(reader, Refresh::Search).await;
    }

    /// Reuse the current page if it belongs to this reader and has not changed.
    pub async fn refresh_detail<V: SanitizedVaultReader + 'static>(&mut self, reader: &Reader<V>) {
        self.refresh(reader, Refresh::Detail).await;
    }
}

type Hook = Box<dyn Fn(&std::panic::PanicHookInfo<'_>) + Send + Sync + 'static>;

struct PanicGuard(Option<Arc<Hook>>);

impl PanicGuard {
    fn install() -> Self {
        let previous = Arc::new(std::panic::take_hook());
        let delegate = Arc::clone(&previous);
        // Release builds abort without unwinding, so Drop alone cannot restore the terminal.
        std::panic::set_hook(Box::new(move |info| {
            ratatui::restore();
            let _ = execute!(io::stdout(), Show);
            delegate(info);
        }));
        Self(Some(previous))
    }
}

impl Drop for PanicGuard {
    fn drop(&mut self) {
        if !std::thread::panicking()
            && let Some(previous) = self.0.take()
        {
            drop(std::panic::take_hook());
            if let Ok(hook) = Arc::try_unwrap(previous) {
                std::panic::set_hook(hook);
            }
        }
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = ratatui::try_restore();
        let _ = execute!(io::stdout(), Show);
    }
}

/// Run the interactive sanitized archive explorer and restore the caller's terminal on exit.
pub async fn run_interactive_tui<V: SanitizedVaultReader + 'static>(
    reader: Reader<V>,
) -> Result<(), String> {
    let token = reader.index().change_token().map_err(|e| e.to_string())?;
    let stats = reader.index().stats().map_err(|e| e.to_string())?;
    let mut app = TuiApp::new(stats, Vec::new());
    app.index_token = Some(token);

    let _panic = PanicGuard::install();
    enable_raw_mode().map_err(|e| format!("enable raw mode: {e}"))?;
    let _guard = TerminalGuard;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen).map_err(|e| format!("enter alternate screen: {e}"))?;
    let mut terminal =
        Terminal::new(CrosstermBackend::new(stdout)).map_err(|e| format!("init terminal: {e}"))?;
    app.refresh_from_gateway(&reader).await;
    while !app.should_quit() {
        terminal
            .draw(|frame| render_app(frame, &app))
            .map_err(|e| format!("draw terminal: {e}"))?;
        let action = match event::read().map_err(|e| format!("read event: {e}"))? {
            Event::Key(key) => app.handle_key(key),
            _ => Refresh::None,
        };
        app.refresh(&reader, action).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Hook, PanicGuard};
    use std::sync::Arc;

    #[test]
    fn installs_a_wrapper_and_restores_the_exact_previous_panic_hook() -> Result<(), &'static str> {
        let host = Arc::new(std::panic::take_hook());
        let forward = Arc::clone(&host);
        let previous: Hook = Box::new(move |info| forward(info));
        let address = |hook: &Hook| std::ptr::from_ref(hook.as_ref()).cast::<()>();
        let original = address(&previous);
        std::panic::set_hook(previous);
        let guard = PanicGuard::install();
        let wrapped = std::panic::take_hook();
        let during = address(&wrapped);
        std::panic::set_hook(wrapped);
        drop(guard);
        let restored = std::panic::take_hook();
        let after = address(&restored);
        drop(restored);
        std::panic::set_hook(Arc::try_unwrap(host).map_err(|_| "test hook leaked")?);
        assert_ne!(during, original);
        assert_eq!(after, original);
        Ok(())
    }
}
