//! Command history for AXIS Terminal: persistence and reverse search.
//!
//! One command per line on disk (commands come from the terminal's
//! single-line input, so they never contain a newline). Host-tested.

use alloc::string::String;
use alloc::vec::Vec;

/// How many recent commands are kept in memory and on disk.
pub const MAX_ENTRIES: usize = 500;

/// Parses a stored history file, dropping blank lines and keeping the
/// newest [`MAX_ENTRIES`] commands.
pub fn decode(text: &str) -> Vec<String> {
    let mut history: Vec<String> = text.lines().filter(|line| !line.trim().is_empty()).map(String::from).collect();
    trim(&mut history);
    history
}

/// Serialises history as one command per line.
pub fn encode(history: &[String]) -> String {
    let mut out = String::new();
    for line in history {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Appends `line` unless it is blank, contains a line break or repeats the
/// previous command. Returns whether the history changed.
pub fn add(history: &mut Vec<String>, line: &str) -> bool {
    if line.trim().is_empty() || line.contains(['\n', '\r']) {
        return false;
    }
    if history.last().map(String::as_str) == Some(line) {
        return false;
    }
    history.push(String::from(line));
    trim(history);
    true
}

fn trim(history: &mut Vec<String>) {
    if history.len() > MAX_ENTRIES {
        let drop = history.len() - MAX_ENTRIES;
        history.drain(..drop);
    }
}

/// Reverse substring search through `history`: the newest index below
/// `before` (or the whole history) whose command contains `query`.
pub fn find(history: &[String], query: &str, before: Option<usize>) -> Option<usize> {
    let end = before.unwrap_or(history.len()).min(history.len());
    (0..end).rev().find(|&i| history[i].contains(query))
}

/// Incremental reverse search (Ctrl+R) over the command history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Search {
    query: String,
    matched: Option<usize>,
    failed: bool,
}

impl Search {
    /// Starts a search with an empty query, matching the newest command.
    pub fn new(history: &[String]) -> Search {
        Search { query: String::new(), matched: history.len().checked_sub(1), failed: false }
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    /// Index into the history of the selected command, if any.
    pub fn matched(&self) -> Option<usize> {
        self.matched
    }

    /// True when the current query matched nothing.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Adds a character to the query and searches from the newest command.
    pub fn push(&mut self, ch: char, history: &[String]) {
        self.query.push(ch);
        self.requery(history);
    }

    /// Removes the last character of the query and searches again.
    pub fn backspace(&mut self, history: &[String]) {
        if self.query.pop().is_some() {
            self.requery(history);
        }
    }

    /// Moves to the next older command matching the query.
    pub fn older(&mut self, history: &[String]) {
        match self.matched {
            Some(i) => match find(history, &self.query, Some(i)) {
                Some(j) => {
                    self.matched = Some(j);
                    self.failed = false;
                }
                None => self.failed = true,
            },
            None => self.requery(history),
        }
    }

    fn requery(&mut self, history: &[String]) {
        if self.query.is_empty() {
            self.matched = history.len().checked_sub(1);
            self.failed = false;
            return;
        }
        self.matched = find(history, &self.query, None);
        self.failed = self.matched.is_none();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn sample() -> Vec<String> {
        vec![String::from("ls /tmp"), String::from("echo hello"), String::from("ls -l /")]
    }

    #[test]
    fn encode_decode_round_trip_and_trim() {
        let h = sample();
        assert_eq!(decode(&encode(&h)), h);
        assert_eq!(decode("one\r\n\n  \ntwo\n"), vec![String::from("one"), String::from("two")]);
    }

    #[test]
    fn add_skips_blank_duplicate_and_multiline_commands() {
        let mut h = Vec::new();
        assert!(add(&mut h, "echo hi"));
        assert!(!add(&mut h, "echo hi"));
        assert!(!add(&mut h, "   "));
        assert!(!add(&mut h, "one\ntwo"));
        assert!(add(&mut h, "pwd"));
        assert_eq!(h, vec![String::from("echo hi"), String::from("pwd")]);
    }

    #[test]
    fn add_keeps_newest_max_entries() {
        let mut h = Vec::new();
        for i in 0..MAX_ENTRIES + 3 {
            assert!(add(&mut h, &alloc::format!("cmd{i}")));
        }
        assert_eq!(h.len(), MAX_ENTRIES);
        assert_eq!(h.first().map(String::as_str), Some("cmd3"));
        assert_eq!(h.last().map(String::as_str), Some("cmd502"));
    }

    #[test]
    fn search_is_incremental_and_walks_older_matches() {
        let h = sample();
        let mut s = Search::new(&h);
        assert_eq!(s.matched(), Some(2));
        assert!(!s.failed());

        s.older(&h);
        assert_eq!(s.matched(), Some(1));
        s.older(&h);
        assert_eq!(s.matched(), Some(0));
        s.older(&h);
        assert_eq!(s.matched(), Some(0));
        assert!(s.failed());

        let mut s = Search::new(&h);
        for ch in "ls".chars() {
            s.push(ch, &h);
        }
        assert_eq!(s.query(), "ls");
        assert_eq!(s.matched(), Some(2));
        s.older(&h);
        assert_eq!(s.matched(), Some(0));
        s.backspace(&h);
        s.backspace(&h);
        assert_eq!(s.matched(), Some(2));
        assert!(!s.failed());
    }

    #[test]
    fn failed_query_recovers_when_edited() {
        let h = sample();
        let mut s = Search::new(&h);
        for ch in "zzz".chars() {
            s.push(ch, &h);
        }
        assert!(s.failed());
        assert_eq!(s.matched(), None);
        for _ in 0..3 {
            s.backspace(&h);
        }
        assert!(!s.failed());
        assert_eq!(s.matched(), Some(2));

        let mut empty = Search::new(&[]);
        assert_eq!(empty.matched(), None);
        empty.push('x', &[]);
        assert!(empty.failed());
    }
}
