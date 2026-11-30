//! Every path any AI session has touched, across sessions, for the "What AI
//! has seen" explorer.
//!
//! The engine keeps per-session path tables and forgets ended sessions; the
//! ledger keeps one tree of paths for all of them. It is fed the same
//! [`LiveEvent`]s the journal records, so replaying the journal rebuilds it,
//! and it does no I/O. It lives outside the engine (see `Hub`), because
//! answering a query walks the tree and every file open on Linux waits on the
//! engine lock.
//!
//! Each path remembers what each agent did to it (one [`Entry`] per agent and
//! inside/outside-the-project), so filters combine exactly: "Codex, changed,
//! in the last week, outside its project" is a test of entries, not an
//! approximation from totals.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::sync::Arc;

use sentinel_model::{Access, AccessKind, LiveEvent, RuleHit, SessionId, SessionInfo};
use serde::Serialize;

use crate::category::{classify, Category};
use crate::config::{Config, CASE_INSENSITIVE};
use crate::engine::normalized;

/// Nodes (path components) kept. Over this, the least valuable are dropped.
const NODE_BUDGET: usize = 250_000;
/// Compaction goes down to this share of the budget, so it doesn't run again
/// at the next access.
const COMPACT_TO_PERCENT: usize = 90;
/// Paths deeper than this are not recorded (and keep the walk's recursion
/// shallow).
const MAX_DEPTH: usize = 200;
/// Entries kept per path; later agents share the last one.
const MAX_ENTRIES: usize = 32;
/// The name given to accesses whose session start is no longer known.
pub const UNKNOWN_AGENT: &str = "Unknown tool";

const LIST: u8 = 1;
const READ: u8 = 2;
const WRITE: u8 = 4;
const CREATE: u8 = 8;
const DELETE: u8 = 16;
const RENAME: u8 = 32;
const EXEC: u8 = 64;
const READ_BITS: u8 = READ | EXEC;
const CHANGE_BITS: u8 = WRITE | CREATE | DELETE | RENAME;

fn bit(kind: AccessKind) -> u8 {
    match kind {
        AccessKind::List => LIST,
        AccessKind::Read => READ,
        AccessKind::Write => WRITE,
        AccessKind::Create => CREATE,
        AccessKind::Delete => DELETE,
        AccessKind::Rename => RENAME,
        AccessKind::Exec => EXEC,
        AccessKind::Connect => 0,
    }
}

fn kinds_of(bits: u8) -> Vec<AccessKind> {
    AccessKind::ALL
        .into_iter()
        .filter(|&k| bits & bit(k) != 0)
        .collect()
}

/// What one agent did to a path, from one place relative to its project.
#[derive(Debug, Clone)]
struct Entry {
    agent: u16,
    /// The session had a working folder and the path is outside it.
    outside: bool,
    kinds: u8,
    first_ts: i64,
    last_ts: i64,
    last_read: i64,
    last_change: i64,
    count: u32,
}

impl Entry {
    fn record(&mut self, kinds: u8, ts: i64) {
        self.kinds |= kinds;
        self.first_ts = self.first_ts.min(ts);
        self.last_ts = self.last_ts.max(ts);
        if kinds & READ_BITS != 0 {
            self.last_read = self.last_read.max(ts);
        }
        if kinds & CHANGE_BITS != 0 {
            self.last_change = self.last_change.max(ts);
        }
        self.count = self.count.saturating_add(1);
    }
}

#[derive(Debug, Clone)]
struct Seen {
    entries: Vec<Entry>,
    /// The latest size reported for it.
    size: Option<u64>,
    size_ts: i64,
    /// 1 + the index of the rule that matched when it was touched; 0 if none.
    hit: u16,
    refused: bool,
    /// Deleted or renamed away, as of the last time it was touched.
    gone: bool,
    is_dir: bool,
    category: Category,
    last_session: SessionId,
    last_ts: i64,
}

impl Seen {
    fn kinds(&self) -> u8 {
        self.entries.iter().fold(0, |k, e| k | e.kinds)
    }

    /// Made and then gone without ever being read: a temporary file, such as
    /// an editor's save. Hidden, and the first to go when space runs out.
    fn transient(&self) -> bool {
        let kinds = self.kinds();
        self.gone && kinds & CREATE != 0 && kinds & READ_BITS == 0
    }
}

#[derive(Debug)]
struct Node {
    name: Box<str>,
    parent: u32,
    /// Sorted by name (case-folded where the OS is case-insensitive).
    children: Vec<u32>,
    seen: Option<Box<Seen>>,
}

struct SessionMeta {
    agent: u16,
    /// The session's working folder, normalized and case-folded for comparing.
    cwd: Option<String>,
}

pub struct Ledger {
    config: Arc<Config>,
    /// `nodes[0]` is the root above `/` and the Windows drive letters.
    nodes: Vec<Node>,
    agents: Vec<String>,
    agent_ids: HashMap<String, u16>,
    rules: Vec<String>,
    rule_ids: HashMap<String, u16>,
    sessions: HashMap<SessionId, SessionMeta>,
    node_budget: usize,
    /// Paths dropped to stay within the budget, or too deep to keep.
    trimmed: u64,
    /// Changes whenever what a query would answer could have changed.
    generation: u64,
    first_ts: Option<i64>,
    /// Some access came from a session whose start isn't known.
    unknown_used: bool,
}

fn fold(s: &str) -> String {
    if CASE_INSENSITIVE {
        s.to_lowercase()
    } else {
        s.to_string()
    }
}

fn cmp_names(a: &str, b: &str) -> Ordering {
    if CASE_INSENSITIVE {
        a.chars()
            .flat_map(char::to_lowercase)
            .cmp(b.chars().flat_map(char::to_lowercase))
    } else {
        a.cmp(b)
    }
}

fn is_drive(name: &str) -> bool {
    let b = name.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn components(path: &str) -> Vec<&str> {
    path.split('/').filter(|c| !c.is_empty()).collect()
}

/// What to show and count: an agent, a time window, what was done, where.
#[derive(Debug, Clone, Default)]
pub struct Filter {
    /// An agent's name; one the ledger has never seen matches nothing.
    pub agent: Option<String>,
    /// Only what was touched at or after this time (ms).
    pub since: Option<i64>,
    pub only: Only,
    /// Only what is outside the folder the session started in.
    pub outside: bool,
    /// Only these kinds of file; empty means all.
    pub categories: Vec<Category>,
    /// Size blocks by bytes instead of by number of files.
    pub by_bytes: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Only {
    #[default]
    All,
    Read,
    Changed,
}

/// How much of the tree to return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// Many levels at once, for the treemap.
    Map,
    /// The folder's own children, for expanding a row of the tree.
    Tree,
}

impl Shape {
    fn budget(self) -> usize {
        match self {
            Shape::Map => 2_000,
            Shape::Tree => 501,
        }
    }
    fn per_folder(self) -> usize {
        match self {
            Shape::Map => 80,
            Shape::Tree => 500,
        }
    }
    fn max_depth(self) -> usize {
        match self {
            Shape::Map => usize::MAX,
            Shape::Tree => 1,
        }
    }
}

/// A [`Filter`] with its names resolved to ids.
struct Resolved {
    agent: Option<u16>,
    since: Option<i64>,
    only: Only,
    outside: bool,
    categories: u16,
    by_bytes: bool,
}

impl Resolved {
    fn last_match(&self, e: &Entry) -> Option<i64> {
        if self.agent.is_some_and(|a| e.agent != a) || (self.outside && !e.outside) {
            return None;
        }
        let last = match self.only {
            Only::All => e.last_ts,
            Only::Read if e.kinds & READ_BITS != 0 => e.last_read,
            Only::Changed if e.kinds & CHANGE_BITS != 0 => e.last_change,
            _ => return None,
        };
        self.since.is_none_or(|t| last >= t).then_some(last)
    }
}

/// What a path counts for under a filter.
struct Leaf {
    files: u64,
    bytes: u64,
    unknown: u64,
    listed: u64,
    changed: u64,
    hit: u64,
    first_ts: i64,
    last_ts: i64,
    category: Option<Category>,
    /// Which of the path's entries passed the filter.
    entries: u32,
}

/// Totals for a path and everything under it.
#[derive(Debug, Clone, Default)]
struct Agg {
    files: u64,
    bytes: u64,
    unknown: u64,
    listed: u64,
    changed: u64,
    hit: u64,
    first_ts: i64,
    last_ts: i64,
    cat_files: [u64; 10],
    cat_bytes: [u64; 10],
    /// Sorted and unique.
    agents: Vec<u16>,
}

impl Agg {
    fn empty() -> Self {
        Self {
            first_ts: i64::MAX,
            last_ts: i64::MIN,
            ..Default::default()
        }
    }

    fn add(&mut self, o: &Agg) {
        self.files += o.files;
        self.bytes += o.bytes;
        self.unknown += o.unknown;
        self.listed += o.listed;
        self.changed += o.changed;
        self.hit += o.hit;
        self.first_ts = self.first_ts.min(o.first_ts);
        self.last_ts = self.last_ts.max(o.last_ts);
        for i in 0..10 {
            self.cat_files[i] += o.cat_files[i];
            self.cat_bytes[i] += o.cat_bytes[i];
        }
        for &a in &o.agents {
            if let Err(at) = self.agents.binary_search(&a) {
                self.agents.insert(at, a);
            }
        }
    }
}

/// Files and folders counted per node, before the full totals are needed.
#[derive(Debug, Clone, Copy, Default)]
struct Weight {
    files: u64,
    bytes: u64,
    listed: u64,
}

impl Weight {
    fn add(&mut self, o: Weight) {
        self.files += o.files;
        self.bytes += o.bytes;
        self.listed += o.listed;
    }
    fn shown(self) -> bool {
        self.files > 0 || self.listed > 0
    }
    fn size(self, by_bytes: bool) -> u64 {
        if by_bytes {
            self.bytes
        } else {
            self.files
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct CategoryTotals {
    pub files: u64,
    pub bytes: u64,
}

/// What a folder shows for the children that didn't make the cut.
#[derive(Debug, Clone, Serialize)]
pub struct More {
    pub count: u64,
    pub files: u64,
    pub bytes: u64,
}

/// What one agent did to a path.
#[derive(Debug, Clone, Serialize)]
pub struct AgentTouch {
    pub agent: String,
    pub outside: bool,
    pub kinds: Vec<AccessKind>,
    pub first_ts: i64,
    pub last_ts: i64,
    pub count: u32,
}

/// What is known about a path itself, as opposed to what is under it.
#[derive(Debug, Clone, Serialize)]
pub struct SeenFile {
    pub category: Category,
    pub kinds: Vec<AccessKind>,
    pub size: Option<u64>,
    /// The rule that matched when it was touched.
    pub rule: Option<String>,
    pub refused: bool,
    pub gone: bool,
    pub session: SessionId,
    pub touches: Vec<AgentTouch>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeenNode {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub files: u64,
    pub bytes: u64,
    /// Files whose size isn't known: counted, but they take no area by bytes.
    pub unknown_size: u64,
    /// Folders that were looked into (listed) rather than their files opened.
    pub listed: u64,
    pub changed: u64,
    /// Files that matched a protected rule when they were touched.
    pub hit: u64,
    pub first_ts: i64,
    pub last_ts: i64,
    pub agents: Vec<String>,
    pub categories: BTreeMap<Category, CategoryTotals>,
    /// The rule that covers this path now, which may be newer than the touch.
    pub covered: Option<RuleHit>,
    pub file: Option<SeenFile>,
    pub children: Vec<SeenNode>,
    pub more: Option<More>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SeenView {
    pub path: String,
    /// When the history this is built from begins.
    pub since: Option<i64>,
    /// Paths not kept to stay within memory.
    pub trimmed: u64,
    pub generation: u64,
    pub agents: Vec<String>,
    pub node: SeenNode,
}

impl Ledger {
    pub fn new(config: Arc<Config>) -> Self {
        let mut ledger = Self {
            config,
            nodes: vec![Node {
                name: "".into(),
                parent: 0,
                children: Vec::new(),
                seen: None,
            }],
            agents: Vec::new(),
            agent_ids: HashMap::new(),
            rules: Vec::new(),
            rule_ids: HashMap::new(),
            sessions: HashMap::new(),
            node_budget: NODE_BUDGET,
            trimmed: 0,
            generation: 0,
            first_ts: None,
            unknown_used: false,
        };
        ledger.agent(UNKNOWN_AGENT);
        ledger
    }

    /// A ledger that compacts at `nodes` instead of the default, so tests
    /// don't need hundreds of thousands of paths.
    #[cfg(test)]
    fn with_budget(mut self, nodes: usize) -> Self {
        self.node_budget = nodes;
        self
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn home(&self) -> &str {
        self.config.home()
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn trimmed(&self) -> u64 {
        self.trimmed
    }

    /// When the oldest access recorded happened.
    pub fn since(&self) -> Option<i64> {
        self.first_ts
    }

    pub fn len(&self) -> usize {
        self.nodes.len() - 1
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.len() == 1
    }

    fn agent(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.agent_ids.get(name) {
            return id;
        }
        // A runaway number of names shares the last id rather than growing.
        let id = u16::try_from(self.agents.len()).unwrap_or(u16::MAX);
        if id == u16::MAX {
            return id;
        }
        self.agents.push(name.to_string());
        self.agent_ids.insert(name.to_string(), id);
        id
    }

    fn rule(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.rule_ids.get(name) {
            return id + 1;
        }
        let Ok(id) = u16::try_from(self.rules.len()) else {
            return 0;
        };
        if id == u16::MAX - 1 {
            return 0;
        }
        self.rules.push(name.to_string());
        self.rule_ids.insert(name.to_string(), id);
        id + 1
    }

    fn agent_name(&self, id: u16) -> &str {
        self.agents
            .get(id as usize)
            .map_or(UNKNOWN_AGENT, String::as_str)
    }

    /// Update from one event. Only session starts and accesses matter.
    pub fn apply(&mut self, event: &LiveEvent) {
        match event {
            LiveEvent::SessionStarted(info) => self.register(info),
            LiveEvent::Access(a) => self.record(a),
            _ => {}
        }
    }

    fn register(&mut self, info: &SessionInfo) {
        let agent = self.agent(&info.agent);
        let cwd = info
            .cwd
            .as_deref()
            .map(|c| fold(normalized(c).trim_end_matches('/')));
        self.sessions.insert(info.id, SessionMeta { agent, cwd });
    }

    fn record(&mut self, a: &Access) {
        if a.kind == AccessKind::Connect {
            return;
        }
        match &a.to_path {
            Some(to) => {
                // A rename: the source is gone, the destination is new, and
                // each end has its own rule. The destination takes the size
                // the source had.
                let from_hit = self.config.protected(&a.path, a.kind).map(|h| h.rule);
                self.touch(a, &a.path, AccessKind::Rename, from_hit, a.size);
                let size = a.size.or_else(|| self.size_at_or_before(&a.path, a.ts));
                let to_hit = self
                    .config
                    .protected(to, AccessKind::Create)
                    .map(|h| h.rule);
                self.touch(a, to, AccessKind::Create, to_hit, size);
            }
            None => {
                let hit = a.protected.as_ref().map(|h| h.rule.clone());
                self.touch(a, &a.path, a.kind, hit, a.size);
            }
        }
    }

    fn size_at_or_before(&self, path: &str, ts: i64) -> Option<u64> {
        let id = self.find(&components(normalized(path)))?;
        let seen = self.nodes[id as usize].seen.as_ref()?;
        seen.size.filter(|_| seen.size_ts <= ts)
    }

    fn touch(
        &mut self,
        a: &Access,
        path: &str,
        kind: AccessKind,
        hit: Option<String>,
        size: Option<u64>,
    ) {
        if path.is_empty() {
            return;
        }
        let path = normalized(path);
        let comps = components(path);
        if comps.is_empty() {
            return;
        }
        if comps.len() > MAX_DEPTH {
            self.trimmed += 1;
            return;
        }
        let (agent, outside) = match self.sessions.get(&a.session_id) {
            Some(meta) => {
                let outside = meta.cwd.as_deref().is_some_and(|cwd| {
                    let p = fold(path);
                    !(p == cwd || p.strip_prefix(cwd).is_some_and(|r| r.starts_with('/')))
                });
                (meta.agent, outside)
            }
            None => (0, false),
        };
        self.unknown_used |= agent == 0;
        let hit = hit.map_or(0, |name| self.rule(&name));
        let category = if a.is_dir {
            Category::Other
        } else {
            classify(path, self.config.home())
        };

        let id = self.find_or_create(&comps) as usize;
        self.first_ts = Some(self.first_ts.map_or(a.ts, |t| t.min(a.ts)));
        self.generation += 1;

        let seen = self.nodes[id].seen.get_or_insert_with(|| {
            Box::new(Seen {
                // Most paths are touched by one tool, from one place.
                entries: Vec::with_capacity(1),
                size: None,
                size_ts: i64::MIN,
                hit: 0,
                refused: false,
                gone: false,
                is_dir: false,
                category,
                last_session: a.session_id,
                last_ts: a.ts,
            })
        });
        let bits = bit(kind);
        let at = seen
            .entries
            .iter()
            .position(|e| e.agent == agent && e.outside == outside);
        let index = match at {
            Some(i) => i,
            // Too many agents on one path: the rest share the last entry.
            None if seen.entries.len() == MAX_ENTRIES => MAX_ENTRIES - 1,
            None => {
                seen.entries.push(Entry {
                    agent,
                    outside,
                    kinds: 0,
                    first_ts: a.ts,
                    last_ts: a.ts,
                    last_read: i64::MIN,
                    last_change: i64::MIN,
                    count: 0,
                });
                seen.entries.len() - 1
            }
        };
        seen.entries[index].record(bits, a.ts);
        if size.is_some() && a.ts >= seen.size_ts {
            seen.size = size;
            seen.size_ts = a.ts;
        }
        if seen.hit == 0 {
            seen.hit = hit;
        }
        seen.refused |= a.refused;
        seen.is_dir |= a.is_dir;
        if !seen.is_dir {
            seen.category = category;
        }
        seen.last_session = a.session_id;
        seen.last_ts = seen.last_ts.max(a.ts);
        match kind {
            AccessKind::Delete | AccessKind::Rename => seen.gone = true,
            AccessKind::List => {}
            _ => seen.gone = false,
        }

        if self.nodes.len() > self.node_budget {
            self.compact();
        }
    }

    fn child_at(&self, parent: u32, name: &str) -> Result<usize, usize> {
        self.nodes[parent as usize]
            .children
            .binary_search_by(|&c| cmp_names(&self.nodes[c as usize].name, name))
    }

    fn find(&self, comps: &[&str]) -> Option<u32> {
        let mut at = 0u32;
        for name in comps {
            let i = self.child_at(at, name).ok()?;
            at = self.nodes[at as usize].children[i];
        }
        Some(at)
    }

    fn find_or_create(&mut self, comps: &[&str]) -> u32 {
        let mut at = 0u32;
        for name in comps {
            at = match self.child_at(at, name) {
                Ok(i) => self.nodes[at as usize].children[i],
                Err(i) => {
                    let id = self.nodes.len() as u32;
                    self.nodes.push(Node {
                        name: (*name).into(),
                        parent: at,
                        children: Vec::new(),
                        seen: None,
                    });
                    self.nodes[at as usize].children.insert(i, id);
                    id
                }
            };
        }
        at
    }

    /// Drop the least valuable paths until there are `COMPACT_TO_PERCENT` of
    /// the budget: temporary files first, then whatever was touched longest
    /// ago. Protected paths and secrets are never dropped.
    fn compact(&mut self) {
        let target = self.node_budget * COMPACT_TO_PERCENT / 100;
        let mut droppable: Vec<(bool, i64, u32)> = Vec::new();
        for (id, node) in self.nodes.iter().enumerate() {
            if let Some(seen) = &node.seen {
                if seen.hit == 0 && seen.category != Category::Secret {
                    // Temporary files sort before everything else.
                    droppable.push((!seen.transient(), seen.last_ts, id as u32));
                }
            }
        }
        droppable.sort_unstable();
        let mut excess = self.nodes.len().saturating_sub(target);
        let mut dropped = HashSet::new();
        for (_, _, id) in droppable {
            if excess == 0 {
                break;
            }
            dropped.insert(id);
            // A path with nothing under it frees its node; otherwise it only
            // forgets what it knew.
            if self.nodes[id as usize].children.is_empty() {
                excess -= 1;
            }
        }
        self.trimmed += dropped.len() as u64;
        self.rebuild(&dropped);
        self.generation += 1;
    }

    /// Copy the tree without the `dropped` paths' own records, and without
    /// folders left holding nothing.
    fn rebuild(&mut self, dropped: &HashSet<u32>) {
        let old = std::mem::take(&mut self.nodes);
        let mut old: Vec<Option<Node>> = old.into_iter().map(Some).collect();
        let mut nodes = Vec::with_capacity(old.len());
        nodes.push(Node {
            name: "".into(),
            parent: 0,
            children: Vec::new(),
            seen: None,
        });
        // Depth-first, so a folder's survival is known after its children.
        fn copy(
            id: u32,
            old: &mut [Option<Node>],
            dropped: &HashSet<u32>,
            nodes: &mut Vec<Node>,
            parent: u32,
        ) -> Option<u32> {
            let mut node = old[id as usize].take()?;
            if dropped.contains(&id) {
                node.seen = None;
            }
            let children = std::mem::take(&mut node.children);
            let at = nodes.len() as u32;
            let seen = node.seen.take();
            nodes.push(Node {
                name: node.name,
                parent,
                children: Vec::new(),
                seen,
            });
            let kept: Vec<u32> = children
                .into_iter()
                .filter_map(|c| copy(c, old, dropped, nodes, at))
                .collect();
            if kept.is_empty() && nodes[at as usize].seen.is_none() {
                nodes.pop();
                return None;
            }
            nodes[at as usize].children = kept;
            Some(at)
        }
        let top: Vec<u32> = old[0]
            .as_ref()
            .map(|n| n.children.clone())
            .unwrap_or_default();
        let mut kept = Vec::new();
        for c in top {
            if let Some(at) = copy(c, &mut old, dropped, &mut nodes, 0) {
                kept.push(at);
            }
        }
        nodes[0].children = kept;
        self.nodes = nodes;
    }

    // ---- queries ----

    fn resolve(&self, filter: &Filter) -> Resolved {
        Resolved {
            agent: filter
                .agent
                .as_deref()
                .map(|name| self.agent_ids.get(name).copied().unwrap_or(u16::MAX - 1)),
            since: filter.since,
            only: filter.only,
            outside: filter.outside,
            categories: filter
                .categories
                .iter()
                .fold(0, |m, c| m | (1 << c.index())),
            by_bytes: filter.by_bytes,
        }
    }

    /// What `node` counts for under `f`, if anything.
    fn leaf(&self, node: &Node, f: &Resolved) -> Option<Leaf> {
        let seen = node.seen.as_deref()?;
        if seen.transient() {
            return None;
        }
        let mut entries = 0u32;
        let (mut changed, mut first_ts, mut last_ts) = (false, i64::MAX, i64::MIN);
        for (i, e) in seen.entries.iter().enumerate() {
            if let Some(last) = f.last_match(e) {
                entries |= 1 << i;
                changed |= e.kinds & CHANGE_BITS != 0 && f.since.is_none_or(|t| e.last_change >= t);
                first_ts = first_ts.min(e.first_ts);
                last_ts = last_ts.max(last);
            }
        }
        if entries == 0 {
            return None;
        }
        let mut leaf = Leaf {
            files: 0,
            bytes: 0,
            unknown: 0,
            listed: 0,
            changed: u64::from(changed),
            hit: u64::from(seen.hit != 0),
            first_ts,
            last_ts,
            category: None,
            entries,
        };
        if seen.is_dir {
            // Folders have no kind of their own: a category filter is about files.
            if f.categories != 0 {
                return None;
            }
            leaf.listed = 1;
            leaf.hit = 0;
        } else {
            if f.categories != 0 && f.categories & (1 << seen.category.index()) == 0 {
                return None;
            }
            leaf.files = 1;
            leaf.bytes = seen.size.unwrap_or(0);
            leaf.unknown = u64::from(seen.size.is_none());
            leaf.category = Some(seen.category);
        }
        Some(leaf)
    }

    /// Files, bytes and listed folders for every node under `id`.
    fn weigh(&self, id: u32, f: &Resolved, out: &mut [Weight]) -> Weight {
        let node = &self.nodes[id as usize];
        let mut total = Weight::default();
        if let Some(l) = self.leaf(node, f) {
            total.add(Weight {
                files: l.files,
                bytes: l.bytes,
                listed: l.listed,
            });
        }
        for &c in &node.children {
            total.add(self.weigh(c, f, out));
        }
        out[id as usize] = total;
        total
    }

    fn tally_leaf(&self, node: &Node, f: &Resolved, agg: &mut Agg) {
        if let (Some(l), Some(seen)) = (self.leaf(node, f), node.seen.as_deref()) {
            agg.files += l.files;
            agg.bytes += l.bytes;
            agg.unknown += l.unknown;
            agg.listed += l.listed;
            agg.changed += l.changed;
            agg.hit += l.hit;
            agg.first_ts = agg.first_ts.min(l.first_ts);
            agg.last_ts = agg.last_ts.max(l.last_ts);
            if let Some(c) = l.category {
                agg.cat_files[c.index()] += 1;
                agg.cat_bytes[c.index()] += l.bytes;
            }
            for (i, e) in seen.entries.iter().enumerate() {
                if l.entries & (1 << i) != 0 {
                    if let Err(at) = agg.agents.binary_search(&e.agent) {
                        agg.agents.insert(at, e.agent);
                    }
                }
            }
        }
    }

    /// Full totals for the nodes in `want`, in one walk under `id`.
    fn collect(
        &self,
        id: u32,
        f: &Resolved,
        weights: &[Weight],
        want: &HashSet<u32>,
        out: &mut HashMap<u32, Agg>,
        agg: &mut Agg,
    ) {
        if !weights[id as usize].shown() {
            return;
        }
        let node = &self.nodes[id as usize];
        self.tally_leaf(node, f, agg);
        for &c in &node.children {
            if want.contains(&c) {
                let mut child = Agg::empty();
                self.collect(c, f, weights, want, out, &mut child);
                agg.add(&child);
                out.insert(c, child);
            } else {
                self.collect(c, f, weights, want, out, agg);
            }
        }
    }

    fn path_of(&self, id: u32) -> String {
        let mut names = Vec::new();
        let mut at = id;
        while at != 0 {
            names.push(&*self.nodes[at as usize].name);
            at = self.nodes[at as usize].parent;
        }
        names.reverse();
        match names.first() {
            None => "/".to_string(),
            Some(first) if is_drive(first) => names.join("/"),
            Some(_) => format!("/{}", names.join("/")),
        }
    }

    fn child_path(parent: &str, name: &str) -> String {
        if parent == "/" {
            if is_drive(name) {
                name.to_string()
            } else {
                format!("/{name}")
            }
        } else {
            format!("{parent}/{name}")
        }
    }

    /// The tree under `path` (the root if it is `/`), with `filter` applied.
    /// None if there is no such path.
    pub fn view(&self, path: &str, filter: &Filter, shape: Shape) -> Option<SeenView> {
        let top = self.find(&components(normalized(path)))?;
        let f = self.resolve(filter);
        let mut weights = vec![Weight::default(); self.nodes.len()];
        self.weigh(top, &f, &mut weights);

        // Best-first: open the folders holding the most until the budget is
        // spent, so what is drawn is what matters.
        let by_bytes = f.by_bytes;
        let mut chosen: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut mores: HashMap<u32, More> = HashMap::new();
        let mut selected: HashSet<u32> = HashSet::from([top]);
        let mut heap = BinaryHeap::new();
        if !self.nodes[top as usize].children.is_empty() {
            heap.push((weights[top as usize].size(by_bytes), Reverse(top), 0usize));
        }
        while let Some((_, Reverse(id), depth)) = heap.pop() {
            if selected.len() >= shape.budget() {
                break;
            }
            if depth >= shape.max_depth() {
                continue;
            }
            let mut kids: Vec<u32> = self.nodes[id as usize]
                .children
                .iter()
                .copied()
                .filter(|&c| weights[c as usize].shown())
                .collect();
            let rank = |&a: &u32, &b: &u32| {
                let (wa, wb) = (weights[a as usize], weights[b as usize]);
                wb.size(by_bytes)
                    .cmp(&wa.size(by_bytes))
                    .then(wb.files.cmp(&wa.files))
                    .then_with(|| {
                        cmp_names(&self.nodes[a as usize].name, &self.nodes[b as usize].name)
                    })
            };
            let room = shape.budget() - selected.len();
            let take = kids.len().min(shape.per_folder()).min(room);
            if take < kids.len() {
                // Only the returned children need to be ordered.
                kids.select_nth_unstable_by(take, rank);
                let mut more = More {
                    count: 0,
                    files: 0,
                    bytes: 0,
                };
                for &c in &kids[take..] {
                    let w = weights[c as usize];
                    more.count += 1;
                    more.files += w.files;
                    more.bytes += w.bytes;
                }
                mores.insert(id, more);
            }
            kids.truncate(take);
            kids.sort_unstable_by(rank);
            for &c in &kids {
                selected.insert(c);
                if !self.nodes[c as usize].children.is_empty() {
                    heap.push((weights[c as usize].size(by_bytes), Reverse(c), depth + 1));
                }
            }
            chosen.insert(id, kids);
        }

        let mut aggs = HashMap::new();
        let mut total = Agg::empty();
        self.collect(top, &f, &weights, &selected, &mut aggs, &mut total);
        aggs.insert(top, total);
        let top_path = self.path_of(top);
        let node = self.output(top, top_path.clone(), &aggs, &chosen, &mut mores);
        let mut agents: Vec<String> = self.agents.iter().skip(1).cloned().collect();
        if self.unknown_used {
            agents.push(UNKNOWN_AGENT.to_string());
        }
        Some(SeenView {
            path: top_path,
            since: self.first_ts,
            trimmed: self.trimmed,
            generation: self.generation,
            agents,
            node,
        })
    }

    fn output(
        &self,
        id: u32,
        path: String,
        aggs: &HashMap<u32, Agg>,
        chosen: &HashMap<u32, Vec<u32>>,
        mores: &mut HashMap<u32, More>,
    ) -> SeenNode {
        let children = chosen
            .get(&id)
            .map(|kids| {
                kids.iter()
                    .map(|&c| {
                        let name = &self.nodes[c as usize].name;
                        self.output(c, Self::child_path(&path, name), aggs, chosen, mores)
                    })
                    .collect()
            })
            .unwrap_or_default();
        let empty = Agg::empty();
        let mut node = self.summary_node(id, path, aggs.get(&id).unwrap_or(&empty));
        node.children = children;
        node.more = mores.remove(&id);
        node
    }

    fn summary_node(&self, id: u32, path: String, agg: &Agg) -> SeenNode {
        let node = &self.nodes[id as usize];
        let categories = Category::ALL
            .into_iter()
            .filter(|c| agg.cat_files[c.index()] > 0)
            .map(|c| {
                (
                    c,
                    CategoryTotals {
                        files: agg.cat_files[c.index()],
                        bytes: agg.cat_bytes[c.index()],
                    },
                )
            })
            .collect();
        SeenNode {
            name: if id == 0 {
                "/".to_string()
            } else {
                node.name.to_string()
            },
            is_dir: !node.children.is_empty()
                || node.seen.as_ref().is_some_and(|s| s.is_dir)
                || id == 0,
            files: agg.files,
            bytes: agg.bytes,
            unknown_size: agg.unknown,
            listed: agg.listed,
            changed: agg.changed,
            hit: agg.hit,
            first_ts: if agg.first_ts == i64::MAX {
                0
            } else {
                agg.first_ts
            },
            last_ts: if agg.last_ts == i64::MIN {
                0
            } else {
                agg.last_ts
            },
            agents: agg
                .agents
                .iter()
                .map(|&a| self.agent_name(a).to_string())
                .collect(),
            categories,
            covered: self.config.covered(&path),
            file: node.seen.as_deref().map(|s| self.file(s)),
            children: Vec::new(),
            more: None,
            path,
        }
    }

    fn file(&self, s: &Seen) -> SeenFile {
        SeenFile {
            category: s.category,
            kinds: kinds_of(s.kinds()),
            size: s.size,
            rule: (s.hit != 0).then(|| self.rules[s.hit as usize - 1].clone()),
            refused: s.refused,
            gone: s.gone,
            session: s.last_session,
            touches: s
                .entries
                .iter()
                .map(|e| AgentTouch {
                    agent: self.agent_name(e.agent).to_string(),
                    outside: e.outside,
                    kinds: kinds_of(e.kinds),
                    first_ts: e.first_ts,
                    last_ts: e.last_ts,
                    count: e.count,
                })
                .collect(),
        }
    }

    /// Whether `path` is a folder as far as the ledger knows.
    pub fn is_dir(&self, path: &str) -> Option<bool> {
        let id = self.find(&components(normalized(path)))? as usize;
        let node = &self.nodes[id];
        Some(id == 0 || !node.children.is_empty() || node.seen.as_ref().is_some_and(|s| s.is_dir))
    }

    /// Paths whose name contains `query` (ignoring case) that pass `filter`,
    /// the most recently touched first. Each result has the same totals as its view.
    pub fn search(&self, query: &str, filter: &Filter, limit: usize) -> Vec<SeenNode> {
        if query.is_empty() || limit == 0 {
            return Vec::new();
        }
        let mut hits = BTreeMap::new();
        self.search_below(
            0,
            &query.to_lowercase(),
            &self.resolve(filter),
            limit,
            &mut hits,
            None,
        );
        hits.into_iter()
            .map(|((_, id), agg)| self.summary_node(id, self.path_of(id), &agg))
            .collect()
    }

    /// Accumulate totals only under matching names. A nested match contributes
    /// to its parent even if it falls outside the result limit.
    fn search_below(
        &self,
        id: u32,
        query: &str,
        filter: &Resolved,
        limit: usize,
        hits: &mut BTreeMap<(Reverse<i64>, u32), Agg>,
        mut parent: Option<&mut Agg>,
    ) {
        let node = &self.nodes[id as usize];
        let mut hit = (id != 0 && node.name.to_lowercase().contains(query)).then(Agg::empty);
        let mut active = hit.as_mut().or(parent.as_deref_mut());
        if let Some(agg) = active.as_deref_mut() {
            self.tally_leaf(node, filter, agg);
        }
        for &child in &node.children {
            self.search_below(child, query, filter, limit, hits, active.as_deref_mut());
        }
        if let Some(hit) = hit.filter(|agg| agg.files > 0 || agg.listed > 0) {
            if let Some(parent) = parent {
                parent.add(&hit);
            }
            let rank = (Reverse(hit.last_ts), id);
            if hits.len() == limit {
                if hits
                    .last_key_value()
                    .is_some_and(|(worst, _)| rank >= *worst)
                {
                    return;
                }
                hits.pop_last();
            }
            hits.insert(rank, hit);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_model::{Command, RuleAction};
    use uuid::Uuid;

    const HOME: &str = "/Users/me";

    fn ledger() -> Ledger {
        Ledger::new(Arc::new(Config::defaults(HOME).unwrap()))
    }

    fn start(l: &mut Ledger, agent: &str, cwd: Option<&str>) -> SessionId {
        let id = Uuid::now_v7();
        l.apply(&LiveEvent::SessionStarted(SessionInfo {
            id,
            agent: agent.into(),
            root_pid: 1,
            executable: "/bin/x".into(),
            command: Command::redacted(&["x"]),
            cwd: cwd.map(String::from),
            started_at: 0,
            ended_at: None,
            joined_late: false,
        }));
        id
    }

    fn access(s: SessionId, ts: i64, kind: AccessKind, path: &str, size: Option<u64>) -> Access {
        Access {
            session_id: s,
            ts,
            pid: 2,
            process: "p".into(),
            kind,
            path: path.into(),
            to_path: None,
            is_dir: kind == AccessKind::List,
            protected: None,
            refused: false,
            size,
        }
    }

    fn touch(
        l: &mut Ledger,
        s: SessionId,
        ts: i64,
        kind: AccessKind,
        path: &str,
        size: Option<u64>,
    ) {
        l.apply(&LiveEvent::Access(access(s, ts, kind, path, size)));
    }

    fn view(l: &Ledger, path: &str, f: &Filter) -> SeenView {
        l.view(path, f, Shape::Map).unwrap()
    }

    #[test]
    fn counts_files_bytes_and_categories_up_the_tree() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", Some("/Users/me/code/app"));
        touch(
            &mut l,
            s,
            10,
            AccessKind::Read,
            "/Users/me/Pictures/a.jpg",
            Some(4_000),
        );
        touch(
            &mut l,
            s,
            11,
            AccessKind::Read,
            "/Users/me/Pictures/b.jpg",
            Some(6_000),
        );
        touch(
            &mut l,
            s,
            12,
            AccessKind::Read,
            "/Users/me/code/app/src/main.rs",
            Some(100),
        );
        touch(
            &mut l,
            s,
            13,
            AccessKind::Read,
            "/Users/me/.aws/credentials",
            None,
        );

        let v = view(&l, "/Users/me", &Filter::default());
        assert_eq!(
            (v.node.files, v.node.bytes, v.node.unknown_size),
            (4, 10_100, 1)
        );
        assert_eq!(v.node.categories[&Category::Image].files, 2);
        assert_eq!(v.node.categories[&Category::Image].bytes, 10_000);
        assert_eq!(v.node.categories[&Category::Secret].files, 1);
        assert_eq!(v.node.agents, ["Claude Code"]);
        assert_eq!((v.node.first_ts, v.node.last_ts), (10, 13));
        assert_eq!(v.since, Some(10));
        // Biggest folder first.
        let names: Vec<_> = v.node.children.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names[0], "Pictures");
        assert_eq!(v.node.children[0].path, "/Users/me/Pictures");
    }

    #[test]
    fn filters_combine_exactly() {
        let mut l = ledger();
        let claude = start(&mut l, "Claude Code", Some("/Users/me/code"));
        let codex = start(&mut l, "Codex", Some("/Users/me/code"));
        // Claude read it, Codex wrote it: "Codex + read" must not match.
        touch(
            &mut l,
            claude,
            100,
            AccessKind::Read,
            "/Users/me/Documents/a.pdf",
            Some(10),
        );
        touch(
            &mut l,
            codex,
            200,
            AccessKind::Write,
            "/Users/me/Documents/a.pdf",
            None,
        );
        touch(
            &mut l,
            codex,
            300,
            AccessKind::Read,
            "/Users/me/code/x.rs",
            Some(1),
        );

        let count = |f: Filter| view(&l, "/Users/me", &f).node.files;
        assert_eq!(count(Filter::default()), 2);
        let codex_f = |only| Filter {
            agent: Some("Codex".into()),
            only,
            ..Default::default()
        };
        assert_eq!(count(codex_f(Only::All)), 2);
        assert_eq!(count(codex_f(Only::Changed)), 1);
        assert_eq!(count(codex_f(Only::Read)), 1, "only x.rs, which Codex read");
        let claude_changed = Filter {
            agent: Some("Claude Code".into()),
            only: Only::Changed,
            ..Default::default()
        };
        assert_eq!(count(claude_changed), 0);
        // Time window: only what was touched since 250.
        assert_eq!(
            count(Filter {
                since: Some(250),
                ..Default::default()
            }),
            1
        );
        // Outside the project: the document is, the code isn't.
        let outside = view(
            &l,
            "/Users/me",
            &Filter {
                outside: true,
                ..Default::default()
            },
        );
        assert_eq!(outside.node.files, 1);
        assert_eq!(outside.node.children[0].name, "Documents");
        // An agent never seen matches nothing.
        assert_eq!(
            count(Filter {
                agent: Some("Nobody".into()),
                ..Default::default()
            }),
            0
        );
    }

    #[test]
    fn time_windows_follow_the_matching_operation() {
        let mut l = ledger();
        let session = start(&mut l, "Codex", None);
        // Events may arrive out of timestamp order.
        for (path, recent, earlier) in [
            ("/files/a", AccessKind::Exec, AccessKind::Write),
            ("/files/b", AccessKind::Create, AccessKind::Read),
        ] {
            touch(&mut l, session, 20, recent, path, None);
            touch(&mut l, session, 10, earlier, path, None);
        }
        for (only, expected) in [(Only::Read, "a"), (Only::Changed, "b")] {
            let filter = Filter {
                since: Some(20),
                only,
                ..Default::default()
            };
            let files = view(&l, "/files", &filter).node.children;
            assert_eq!(files.len(), 1);
            assert_eq!(files[0].name, expected);
            assert_eq!(l.search("files", &filter, 1)[0].files, 1);
        }
        let recent = Filter {
            since: Some(20),
            ..Default::default()
        };
        assert_eq!(view(&l, "/files", &recent).node.changed, 1);
    }

    #[test]
    fn a_category_filter_keeps_only_those_files() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "/Users/me/Pictures/a.jpg",
            Some(5),
        );
        touch(
            &mut l,
            s,
            2,
            AccessKind::Read,
            "/Users/me/Documents/a.pdf",
            Some(5),
        );
        touch(&mut l, s, 3, AccessKind::List, "/Users/me/Music", None);
        let v = view(
            &l,
            "/Users/me",
            &Filter {
                categories: vec![Category::Image],
                ..Default::default()
            },
        );
        assert_eq!((v.node.files, v.node.listed), (1, 0));
        assert_eq!(v.node.children.len(), 1);
        assert_eq!(v.node.children[0].name, "Pictures");
    }

    #[test]
    fn a_folder_that_was_only_listed_is_marked_not_dropped() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(&mut l, s, 1, AccessKind::List, "/Users/me/Documents", None);
        let v = view(&l, "/Users/me", &Filter::default());
        assert_eq!((v.node.files, v.node.listed), (0, 1));
        let docs = &v.node.children[0];
        assert_eq!(
            (docs.name.as_str(), docs.listed, docs.is_dir),
            ("Documents", 1, true)
        );
    }

    #[test]
    fn temporary_files_are_hidden_but_deleted_originals_are_not() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        // An editor's save: write a temp file, rename it over the target.
        touch(
            &mut l,
            s,
            1,
            AccessKind::Create,
            "/Users/me/code/.a.rs.tmp",
            None,
        );
        touch(
            &mut l,
            s,
            2,
            AccessKind::Write,
            "/Users/me/code/.a.rs.tmp",
            None,
        );
        let mut rename = access(s, 3, AccessKind::Rename, "/Users/me/code/.a.rs.tmp", None);
        rename.to_path = Some("/Users/me/code/a.rs".into());
        l.apply(&LiveEvent::Access(rename));
        // Something that existed and was deleted stays visible.
        touch(
            &mut l,
            s,
            4,
            AccessKind::Delete,
            "/Users/me/code/old.rs",
            None,
        );

        let v = view(&l, "/Users/me/code", &Filter::default());
        let names: Vec<_> = v.node.children.iter().map(|c| c.name.as_str()).collect();
        assert!(!names.contains(&".a.rs.tmp"), "{names:?}");
        assert!(
            names.contains(&"a.rs") && names.contains(&"old.rs"),
            "{names:?}"
        );
        let old = v.node.children.iter().find(|c| c.name == "old.rs").unwrap();
        assert!(old.file.as_ref().unwrap().gone);
    }

    #[test]
    fn a_rename_gives_the_destination_the_sources_size_and_each_end_its_own_rule() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "/Users/me/Documents/a.pdf",
            Some(777),
        );
        let mut rename = access(s, 2, AccessKind::Rename, "/Users/me/Documents/a.pdf", None);
        rename.to_path = Some("/Users/me/.ssh/a.pdf".into());
        l.apply(&LiveEvent::Access(rename));

        let v = view(&l, "/Users/me", &Filter::default());
        let ssh = v.node.children.iter().find(|c| c.name == ".ssh").unwrap();
        let moved = &ssh.children[0];
        assert_eq!(moved.file.as_ref().unwrap().size, Some(777));
        assert_eq!(
            moved.file.as_ref().unwrap().rule.as_deref(),
            Some("SSH keys")
        );
        let docs = v
            .node
            .children
            .iter()
            .find(|c| c.name == "Documents")
            .unwrap();
        let from = &docs.children[0];
        assert!(from.file.as_ref().unwrap().gone);
        assert_eq!(
            from.file.as_ref().unwrap().rule,
            None,
            "the source isn't protected"
        );
    }

    #[test]
    fn protected_paths_carry_the_rule_and_are_counted() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        let mut a = access(
            s,
            1,
            AccessKind::Read,
            "/Users/me/.aws/credentials",
            Some(40),
        );
        a.protected = Some(RuleHit {
            rule: "Cloud credentials".into(),
            action: RuleAction::Alert,
        });
        l.apply(&LiveEvent::Access(a));
        let v = view(&l, "/Users/me", &Filter::default());
        assert_eq!(v.node.hit, 1);
        let creds = &v.node.children[0].children[0];
        assert_eq!(
            creds.file.as_ref().unwrap().rule.as_deref(),
            Some("Cloud credentials")
        );
        // `covered` is what the rules say now, for the page's "protect this".
        assert_eq!(creds.covered.as_ref().unwrap().rule, "Cloud credentials");
        assert_eq!(
            v.node.children[0].covered.as_ref().unwrap().rule,
            "Cloud credentials"
        );
        assert!(v.node.covered.is_none());
    }

    #[test]
    fn what_each_agent_did_is_kept_apart() {
        let mut l = ledger();
        let a = start(&mut l, "Claude Code", Some("/Users/me/code"));
        let b = start(&mut l, "Codex", Some("/Users/me/code"));
        touch(
            &mut l,
            a,
            10,
            AccessKind::Read,
            "/Users/me/Documents/a.pdf",
            Some(1),
        );
        touch(
            &mut l,
            a,
            30,
            AccessKind::Read,
            "/Users/me/Documents/a.pdf",
            Some(1),
        );
        touch(
            &mut l,
            b,
            20,
            AccessKind::Delete,
            "/Users/me/Documents/a.pdf",
            None,
        );
        let v = view(&l, "/Users/me/Documents", &Filter::default());
        let file = v.node.children[0].file.as_ref().unwrap();
        assert_eq!(file.touches.len(), 2);
        let claude = file
            .touches
            .iter()
            .find(|t| t.agent == "Claude Code")
            .unwrap();
        assert_eq!((claude.count, claude.first_ts, claude.last_ts), (2, 10, 30));
        assert_eq!(claude.kinds, [AccessKind::Read]);
        assert!(claude.outside);
        let codex = file.touches.iter().find(|t| t.agent == "Codex").unwrap();
        assert_eq!(codex.kinds, [AccessKind::Delete]);
        assert_eq!(file.session, b);
    }

    #[test]
    fn an_access_from_a_session_whose_start_is_gone_is_the_unknown_tool() {
        let mut l = ledger();
        touch(
            &mut l,
            Uuid::now_v7(),
            1,
            AccessKind::Read,
            "/Users/me/a.txt",
            None,
        );
        let v = view(&l, "/Users/me", &Filter::default());
        assert_eq!(v.node.agents, [UNKNOWN_AGENT]);
        assert!(v.agents.contains(&UNKNOWN_AGENT.to_string()));
    }

    #[test]
    fn connections_are_not_paths() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            1,
            AccessKind::Connect,
            "api.example.com:443",
            None,
        );
        assert!(l.is_empty());
    }

    #[test]
    fn spellings_of_one_place_are_one_path() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "/private/tmp/x.txt",
            Some(1),
        );
        touch(&mut l, s, 2, AccessKind::Read, "/tmp/x.txt", Some(1));
        let v = view(&l, "/tmp", &Filter::default());
        assert_eq!(v.node.files, 1);
        if CASE_INSENSITIVE {
            touch(&mut l, s, 3, AccessKind::Read, "/TMP/X.TXT", Some(1));
            assert_eq!(view(&l, "/tmp", &Filter::default()).node.files, 1);
        }
    }

    #[test]
    fn private_aliases_match_whole_folder_names() {
        let mut l = ledger();
        let s = start(&mut l, "Codex", None);
        for dir in ["tmp", "var", "etc"] {
            assert_eq!(normalized(&format!("/private/{dir}")), format!("/{dir}"));
            for prefix in ["/private/", "/"] {
                let path = format!("{prefix}{dir}-archive/note.txt");
                touch(&mut l, s, 1, AccessKind::Read, &path, None);
            }
        }
        assert_eq!(view(&l, "/", &Filter::default()).node.files, 6);
    }

    #[test]
    fn drive_letters_sit_beside_the_unix_root() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", Some("C:/Users/me/code"));
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "C:/Users/me/Pictures/a.jpg",
            Some(9),
        );
        let v = view(&l, "C:/Users/me", &Filter::default());
        assert_eq!(v.path, "C:/Users/me");
        assert_eq!(v.node.children[0].path, "C:/Users/me/Pictures");
        let root = view(&l, "/", &Filter::default());
        assert_eq!(root.node.children[0].path, "C:");
        assert_eq!(l.is_dir("C:/Users"), Some(true));
        // The picture is outside the project, and is found by the filter.
        let outside = Filter {
            outside: true,
            ..Default::default()
        };
        assert_eq!(view(&l, "C:/Users/me", &outside).node.files, 1);
    }

    #[test]
    fn a_view_returns_a_bounded_tree_with_the_rest_summed_up() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        for i in 0..300 {
            touch(
                &mut l,
                s,
                i,
                AccessKind::Read,
                &format!("/Users/me/big/f{i}.txt"),
                Some(10 + i as u64),
            );
        }
        let v = l
            .view("/Users/me/big", &Filter::default(), Shape::Tree)
            .unwrap();
        assert_eq!(v.node.files, 300);
        assert_eq!(
            v.node.children.len(),
            300,
            "a tree row shows every child up to its cap"
        );
        let map = view(&l, "/Users/me/big", &Filter::default());
        assert_eq!(map.node.children.len(), Shape::Map.per_folder());
        let more = map.node.more.unwrap();
        assert_eq!(more.count, 220);
        let shown: u64 = map.node.children.iter().map(|c| c.files).sum();
        assert_eq!(shown + more.files, 300);
        // In bytes mode the biggest files lead.
        let by_bytes = view(
            &l,
            "/Users/me/big",
            &Filter {
                by_bytes: true,
                ..Default::default()
            },
        );
        assert_eq!(by_bytes.node.children[0].name, "f299.txt");
        // A tree view does not open sub-folders.
        touch(
            &mut l,
            s,
            1000,
            AccessKind::Read,
            "/Users/me/big/deeper/x/y.txt",
            Some(1),
        );
        let tree = l
            .view("/Users/me/big", &Filter::default(), Shape::Tree)
            .unwrap();
        let deeper = tree
            .node
            .children
            .iter()
            .find(|c| c.name == "deeper")
            .unwrap();
        assert!(deeper.children.is_empty());
        assert_eq!(deeper.files, 1);
    }

    #[test]
    fn a_missing_path_is_none_and_the_root_has_everything() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(&mut l, s, 1, AccessKind::Read, "/Users/me/a.txt", Some(1));
        assert!(l.view("/nope", &Filter::default(), Shape::Map).is_none());
        let root = view(&l, "/", &Filter::default());
        assert_eq!(
            (
                root.node.files,
                root.node.path.as_str(),
                root.node.name.as_str()
            ),
            (1, "/", "/")
        );
    }

    #[test]
    fn search_finds_names_most_recent_first() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "/Users/me/a/Tax-2023.pdf",
            Some(1),
        );
        touch(
            &mut l,
            s,
            5,
            AccessKind::Read,
            "/Users/me/b/tax-2024.pdf",
            Some(1),
        );
        touch(
            &mut l,
            s,
            3,
            AccessKind::Read,
            "/Users/me/b/other.pdf",
            Some(1),
        );
        let hits = l.search("TAX", &Filter::default(), 10);
        let paths: Vec<_> = hits.iter().map(|h| h.path.as_str()).collect();
        assert_eq!(
            paths,
            ["/Users/me/b/tax-2024.pdf", "/Users/me/a/Tax-2023.pdf"]
        );
        assert_eq!(l.search("tax", &Filter::default(), 1).len(), 1);
        assert!(l.search("", &Filter::default(), 10).is_empty());
    }

    #[test]
    fn search_finds_a_folder_by_name_with_what_is_under_it() {
        let mut l = ledger();
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            7,
            AccessKind::Read,
            "/Users/me/Documents/taxes/2025/return.pdf",
            Some(500),
        );
        touch(
            &mut l,
            s,
            9,
            AccessKind::Read,
            "/Users/me/Documents/taxes/2025/w2.pdf",
            Some(250),
        );
        touch(
            &mut l,
            s,
            8,
            AccessKind::Read,
            "/Users/me/code/x.rs",
            Some(1),
        );
        let hits = l.search("taxes", &Filter::default(), 10);
        assert_eq!(hits.len(), 1);
        let folder = &hits[0];
        assert_eq!(folder.path, "/Users/me/Documents/taxes");
        assert!(folder.is_dir);
        assert_eq!((folder.files, folder.bytes, folder.last_ts), (2, 750, 9));
        // A folder only matches while something under it passes the filter.
        let changed = Filter {
            only: Only::Changed,
            ..Default::default()
        };
        assert!(l.search("taxes", &changed, 10).is_empty());
        // Files and their folders both come back, newest first.
        let both: Vec<_> = l
            .search("2025", &Filter::default(), 10)
            .iter()
            .map(|h| h.path.clone())
            .collect();
        assert_eq!(both, ["/Users/me/Documents/taxes/2025"]);
    }

    #[test]
    fn compaction_drops_the_oldest_ordinary_paths_and_keeps_secrets() {
        let mut l = ledger().with_budget(40);
        let s = start(&mut l, "Claude Code", None);
        // Old secrets and a protected hit, then lots of newer ordinary files.
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "/Users/me/Documents/passwords.csv",
            Some(1),
        );
        let mut hit = access(
            s,
            2,
            AccessKind::Read,
            "/Users/me/clients/deal.txt",
            Some(1),
        );
        hit.protected = Some(RuleHit {
            rule: "Clients".into(),
            action: RuleAction::Pause,
        });
        l.apply(&LiveEvent::Access(hit));
        for i in 0..60 {
            touch(
                &mut l,
                s,
                100 + i,
                AccessKind::Read,
                &format!("/Users/me/code/f{i}.rs"),
                Some(1),
            );
        }
        assert!(l.len() <= 40, "{}", l.len());
        assert!(l.trimmed() > 0);
        let v = view(&l, "/Users/me", &Filter::default());
        assert_eq!(v.trimmed, l.trimmed());
        assert_eq!(
            v.node.categories[&Category::Secret].files,
            1,
            "the secret stays"
        );
        assert_eq!(v.node.hit, 1, "the protected hit stays");
        // The newest ordinary files survive; the oldest went.
        let code = v.node.children.iter().find(|c| c.name == "code").unwrap();
        let names: Vec<_> = code.children.iter().map(|c| c.name.as_str()).collect();
        assert!(names.contains(&"f59.rs"));
        assert!(!names.contains(&"f0.rs"));
        // Lookups still work after the arena was rebuilt.
        touch(
            &mut l,
            s,
            999,
            AccessKind::Read,
            "/Users/me/code/f59.rs",
            Some(2),
        );
        assert_eq!(
            view(&l, "/Users/me/code/f59.rs", &Filter::default())
                .node
                .bytes,
            2
        );
    }

    #[test]
    fn compaction_drops_temporary_files_before_anything_else() {
        let mut l = ledger().with_budget(30);
        let s = start(&mut l, "Claude Code", None);
        touch(
            &mut l,
            s,
            1,
            AccessKind::Read,
            "/Users/me/a/old.txt",
            Some(1),
        );
        for i in 0..25 {
            let tmp = format!("/Users/me/a/.tmp{i}");
            touch(&mut l, s, 10 + i, AccessKind::Create, &tmp, None);
            touch(&mut l, s, 10 + i, AccessKind::Delete, &tmp, None);
        }
        let v = view(&l, "/Users/me/a", &Filter::default());
        assert_eq!(
            v.node.files, 1,
            "the old, ordinary file outlived the newer temporary ones"
        );
    }

    #[test]
    fn the_generation_moves_when_something_is_recorded() {
        let mut l = ledger();
        let g = l.generation();
        let s = start(&mut l, "Claude Code", None);
        assert_eq!(l.generation(), g, "starting a session changes no answer");
        touch(&mut l, s, 1, AccessKind::Read, "/Users/me/a.txt", Some(1));
        assert!(l.generation() > g);
    }

    /// Timing for a ledger near its budget. Run with
    /// `cargo test -p sentinel-core --release -- --ignored --nocapture full_ledger`.
    #[test]
    #[ignore = "timing, not behaviour"]
    fn a_full_ledger_answers_in_well_under_a_second() {
        use std::time::Instant;
        let mut l = ledger();
        let a = start(&mut l, "Claude Code", Some("/Users/me/code"));
        let b = start(&mut l, "Codex", Some("/Users/me/code"));
        let t = Instant::now();
        // About 285,000 files, a few levels down, as an `npm install` and a
        // big photo library might leave.
        for i in 0..285_000u32 {
            let path = format!(
                "/Users/me/p{}/q{}/r{}/s{}/file-{i}.{}",
                i % 7,
                (i / 7) % 13,
                (i / 91) % 11,
                (i / 1001) % 17,
                ["rs", "jpg", "pdf", "txt"][(i % 4) as usize]
            );
            let who = if i % 3 == 0 { a } else { b };
            touch(
                &mut l,
                who,
                i64::from(i),
                AccessKind::Read,
                &path,
                Some(u64::from(i % 5000) * 100),
            );
        }
        eprintln!("record {} paths: {:?}", l.len(), t.elapsed());
        assert!(l.len() < NODE_BUDGET, "this is meant to fit");

        let timed = |what: &str, f: &Filter, shape| {
            let t = Instant::now();
            let v = l.view("/Users/me", f, shape).unwrap();
            let took = t.elapsed();
            eprintln!("{what}: {took:?} ({} files)", v.node.files);
            assert!(took.as_millis() < 1_000, "{what} took {took:?}");
        };
        timed("map", &Filter::default(), Shape::Map);
        timed(
            "map, bytes",
            &Filter {
                by_bytes: true,
                ..Default::default()
            },
            Shape::Map,
        );
        timed("tree", &Filter::default(), Shape::Tree);
        timed(
            "map, one tool, changed, outside",
            &Filter {
                agent: Some("Codex".into()),
                only: Only::Read,
                outside: true,
                ..Default::default()
            },
            Shape::Map,
        );
        let t = Instant::now();
        let hits = l.search("file-1234", &Filter::default(), 50);
        eprintln!("search: {:?} ({} hits)", t.elapsed(), hits.len());
        assert!(t.elapsed().as_millis() < 1_000);

        // Over the budget: compaction brings it back down, quickly.
        let t = Instant::now();
        for i in 285_000..320_000u32 {
            touch(
                &mut l,
                a,
                i64::from(i),
                AccessKind::Read,
                &format!("/Users/me/extra/{}/f{i}.txt", i % 50),
                Some(1),
            );
        }
        eprintln!(
            "record 35k more, compacting: {:?} -> {} paths, {} trimmed",
            t.elapsed(),
            l.len(),
            l.trimmed()
        );
        assert!(l.len() <= NODE_BUDGET);
    }
}
