use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use docket_index::MAX_FTS_QUERY_BYTES;

use super::{CASE_PAGE_SIZE, DetailTab, TuiApp, UiMode};

/// Only crossing a result boundary needs a new search during navigation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refresh {
    None,
    Detail,
    Search,
    Reload,
}

impl TuiApp {
    /// Interpret a key synchronously and return the minimum refresh required.
    pub fn handle_key(&mut self, key: KeyEvent) -> Refresh {
        if key.kind == KeyEventKind::Release {
            return Refresh::None;
        }
        let control = key.modifiers.contains(KeyModifiers::CONTROL);
        if control && key.code == KeyCode::Char('c') {
            self.mode = UiMode::Quitting;
            return Refresh::None;
        }
        match &self.mode {
            UiMode::Quitting => Refresh::None,
            UiMode::Help => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('?' | 'q')) {
                    self.mode = UiMode::Normal;
                }
                Refresh::None
            }
            UiMode::Searching { .. } => self.edit_query(key),
            UiMode::Normal => {
                if control && key.code == KeyCode::Char('u') {
                    if !self.query.is_empty() && self.tab != DetailTab::GcDryRun {
                        self.query.clear();
                        return self.first_result();
                    }
                    return Refresh::None;
                }
                if !control {
                    return self.navigate(key.code);
                }
                Refresh::None
            }
        }
    }

    fn finish_query(&mut self, cancel: bool) -> Refresh {
        let UiMode::Searching {
            previous_query,
            previous_selected,
            previous_result_offset,
            previous_tab,
            edited,
        } = std::mem::replace(&mut self.mode, UiMode::Normal)
        else {
            return Refresh::None;
        };
        if cancel {
            let tab_changed = self.tab != previous_tab;
            self.query = previous_query;
            self.selected = previous_selected;
            self.result_offset = previous_result_offset;
            self.tab = previous_tab;
            if edited {
                return Refresh::Search;
            }
            if tab_changed {
                return Refresh::Detail;
            }
        } else if (edited || previous_tab != self.tab) && self.selected_hit().is_some() {
            return self.reset(Refresh::Detail);
        }
        Refresh::None
    }

    fn edit_query(&mut self, key: KeyEvent) -> Refresh {
        match key.code {
            KeyCode::Esc => return self.finish_query(true),
            KeyCode::Enter => return self.finish_query(false),
            KeyCode::Down | KeyCode::PageDown => {
                return self.move_case(true, key.code == KeyCode::PageDown);
            }
            KeyCode::Up | KeyCode::PageUp => {
                return self.move_case(false, key.code == KeyCode::PageUp);
            }
            KeyCode::Char('u')
                if key.modifiers.contains(KeyModifiers::CONTROL) && !self.query.is_empty() =>
            {
                self.query.clear();
            }
            KeyCode::Backspace if self.query.pop().is_some() => {}
            KeyCode::Char(ch)
                if !ch.is_control()
                    && self.query.len() + ch.len_utf8() <= MAX_FTS_QUERY_BYTES
                    && !key
                        .modifiers
                        .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                self.query.push(ch);
            }
            _ => return Refresh::None,
        }
        self.first_result()
    }

    fn first_result(&mut self) -> Refresh {
        self.result_offset = 0;
        self.selected = 0;
        self.reset(Refresh::Search)
    }

    fn reset(&mut self, action: Refresh) -> Refresh {
        self.scroll.set(0);
        // A preview never uses the open event/blob page. Keep it for Esc.
        if let UiMode::Searching { edited, .. } = &mut self.mode {
            *edited = true;
        } else {
            self.offset = 0;
            self.blob = 0;
        }
        action
    }

    fn move_case(&mut self, next: bool, jump: bool) -> Refresh {
        if self.tab == DetailTab::GcDryRun || self.hits.is_empty() {
            return Refresh::None;
        }
        if !jump
            && let Some(index) = self.selected.checked_add_signed(if next { 1 } else { -1 })
            && index < self.hits.len()
        {
            self.selected = index;
            return self.reset(Refresh::Detail);
        }
        let start = if next && self.more_results {
            self.result_offset.checked_add(CASE_PAGE_SIZE)
        } else if !next {
            self.result_offset.checked_sub(CASE_PAGE_SIZE)
        } else {
            None
        };
        let Some(start) = start else {
            return Refresh::None;
        };
        self.result_offset = start;
        self.selected = if next || jump {
            0
        } else {
            CASE_PAGE_SIZE as usize - 1
        };
        self.reset(Refresh::Search)
    }

    pub(super) fn selected_repo(&self) -> Option<&str> {
        self.selected_hit()?
            .repo_id
            .as_deref()
            .filter(|repo| !repo.is_empty())
    }

    fn toggle_repo(&mut self) -> Refresh {
        if self.repo.is_none() {
            let Some(repo) = self.selected_repo() else {
                return Refresh::None;
            };
            self.repo = Some(repo.to_owned());
        } else {
            self.repo = None;
        }
        self.first_result()
    }

    fn switch_to(&mut self, index: usize) -> Refresh {
        let tab = DetailTab::ALL[index % DetailTab::ALL.len()];
        if self.tab == tab {
            return Refresh::None;
        }
        self.tab = tab;
        self.reset(Refresh::Detail)
    }

    fn page(&mut self, next: bool) -> Refresh {
        let Some(page) = self.detail.page() else {
            return Refresh::None;
        };
        let offset = if next && page.has_more {
            page.offset.saturating_add(page.returned)
        } else if !next && page.offset != 0 {
            page.offset.saturating_sub(self.tab.page_size() as usize)
        } else {
            return Refresh::None;
        };
        let Ok(start) = u32::try_from(offset) else {
            return Refresh::None;
        };
        self.offset = start;
        Refresh::Detail
    }

    fn navigate(&mut self, key: KeyCode) -> Refresh {
        let top = self.scroll.get();
        let step = (self.viewport.get() / 2).max(1);
        match key {
            KeyCode::Char('q') => self.mode = UiMode::Quitting,
            KeyCode::Char('?') => self.mode = UiMode::Help,
            KeyCode::Char('/') => {
                self.mode = UiMode::Searching {
                    previous_query: self.query.clone(),
                    previous_selected: self.selected,
                    previous_result_offset: self.result_offset,
                    previous_tab: self.tab,
                    edited: false,
                };
                if self.tab == DetailTab::GcDryRun {
                    self.tab = DetailTab::Card;
                    return Refresh::Detail;
                }
            }
            KeyCode::Char('r') => return self.reset(Refresh::Reload),
            KeyCode::Char('j') | KeyCode::Down => return self.move_case(true, false),
            KeyCode::Char('k') | KeyCode::Up => return self.move_case(false, false),
            KeyCode::Char('J') => return self.move_case(true, true),
            KeyCode::Char('K') => return self.move_case(false, true),
            KeyCode::Char('f') if self.tab != DetailTab::GcDryRun => return self.toggle_repo(),
            KeyCode::Tab | KeyCode::Char(']') => return self.switch_to(self.tab.index() + 1),
            KeyCode::BackTab | KeyCode::Char('[') => {
                return self.switch_to(self.tab.index() + DetailTab::ALL.len() - 1);
            }
            KeyCode::Char(n @ '1'..='5') => return self.switch_to(n as usize - '1' as usize),
            KeyCode::Char('g') | KeyCode::Home => self.scroll.set(0),
            KeyCode::Char('G') | KeyCode::End => self.scroll.set(self.max_scroll.get()),
            KeyCode::Char('u') | KeyCode::PageUp => self.scroll.set(top.saturating_sub(step)),
            KeyCode::Char('d') | KeyCode::PageDown => self
                .scroll
                .set(top.saturating_add(step).min(self.max_scroll.get())),
            KeyCode::Char('l') | KeyCode::Right => return self.page(true),
            KeyCode::Char('h') | KeyCode::Left => return self.page(false),
            KeyCode::Char(ch @ ('n' | 'p'))
                if self.tab == DetailTab::Blob && self.detail.blob_count() > 1 =>
            {
                let count = self.detail.blob_count();
                self.blob = (self.blob + if ch == 'n' { 1 } else { count - 1 }) % count;
                self.offset = 0;
                return Refresh::Detail;
            }
            _ => {}
        }
        Refresh::None
    }
}
