//! Bookkeeping for sources that get no fork events (Linux fanotify): which
//! processes and mounts a source has already seen. Kept free of OS calls so
//! it can be tested anywhere.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::Hash;

/// What `/proc/<pid>/stat` says about a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stat {
    pub ppid: i32,
    /// Start time in clock ticks since boot. A pid that comes back with a
    /// different one is a different process.
    pub start: u64,
}

/// Parse `/proc/<pid>/stat`. The command name in field 2 can hold spaces
/// and parentheses, so parsing starts after the last `)`.
pub(crate) fn parse_stat(stat: &str) -> Option<Stat> {
    let rest = &stat[stat.rfind(')')? + 1..];
    let mut fields = rest.split_whitespace();
    // `rest` starts at field 3 (state): ppid is field 4, starttime field 22.
    let ppid = fields.nth(1)?.parse().ok()?;
    let start = fields.nth(17)?.parse().ok()?;
    Some(Stat { ppid, start })
}

/// Most ancestors looked up for one process.
const MAX_DEPTH: usize = 64;

/// The processes from `pid` upwards that haven't been seen yet, oldest
/// first, with their stats. A subshell (`( … )`, `$( … )`, a `while` loop)
/// is forked and never execs or opens a file, so the first the sensor sees
/// of it is a child naming it as parent; without its fork, that child's
/// accesses can't be tied to the session.
pub(crate) fn unseen_ancestry(
    pid: i32,
    known: impl Fn(i32) -> bool,
    stat: impl Fn(i32) -> Option<Stat>,
) -> Vec<(i32, Stat)> {
    let mut chain = Vec::new();
    let mut next = pid;
    // pid 1 and below are never worth tracking.
    while next > 1 && chain.len() < MAX_DEPTH && !known(next) {
        let Some(s) = stat(next) else { break };
        chain.push((next, s));
        next = s.ppid;
    }
    chain.reverse();
    chain
}

/// Whether a process now running under a pid is the one an event at
/// `event_ms` was about, rather than a newer one that reused the pid: that
/// one started after the event. Start times have one-second resolution.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn same_process(event_ms: i64, process_start_secs: u64) -> bool {
    (process_start_secs as i64).saturating_mul(1000) <= event_ms + 1000
}

/// A map that keeps at most `cap` entries, dropping the one used longest ago.
/// Open-file tables need this: an open whose close is never seen would
/// otherwise stay forever, but starting over loses the handles still in use.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) struct Lru<K, V> {
    cap: usize,
    map: HashMap<K, (V, u64)>,
    /// Use order, oldest first; an entry is current only if its tick matches
    /// the map's, the rest are skipped and dropped as they come up.
    order: VecDeque<(K, u64)>,
    tick: u64,
}

#[cfg_attr(not(windows), allow(dead_code))]
impl<K: Hash + Eq + Clone, V> Lru<K, V> {
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            cap,
            map: HashMap::new(),
            order: VecDeque::new(),
            tick: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    pub(crate) fn insert(&mut self, key: K, value: V) {
        self.tick += 1;
        self.order.push_back((key.clone(), self.tick));
        self.map.insert(key, (value, self.tick));
        self.trim();
    }

    /// Without counting as a use.
    pub(crate) fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    pub(crate) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let entry = self.map.get_mut(key)?;
        self.tick += 1;
        entry.1 = self.tick;
        self.order.push_back((key.clone(), self.tick));
        self.trim();
        // Trimming drops others only, never the entry just used.
        self.map.get_mut(key).map(|(v, _)| v)
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(v, _)| v)
    }

    fn trim(&mut self) {
        while self.map.len() > self.cap {
            let Some((key, tick)) = self.order.pop_front() else {
                break;
            };
            if self.map.get(&key).is_some_and(|(_, t)| *t == tick) {
                self.map.remove(&key);
            }
        }
        // Uses and removals leave stale entries behind; sweep them out now
        // and then so the queue stays proportional to the map.
        if self.order.len() > 4 * self.cap.max(16) {
            let map = &self.map;
            self.order
                .retain(|(k, t)| map.get(k).is_some_and(|(_, current)| current == t));
        }
    }
}

/// A filesystem or mount a source has put a mark on.
#[derive(Debug, Default)]
pub(crate) struct Marked {
    /// Devices marked as a whole filesystem.
    filesystems: HashSet<String>,
    /// (device, mount point) pairs marked individually, for where a
    /// filesystem mark isn't allowed; the device's other mounts still need
    /// theirs.
    mounts: HashSet<(String, String)>,
}

impl Marked {
    pub(crate) fn filesystem(&mut self, device: &str) {
        self.filesystems.insert(device.to_string());
    }

    pub(crate) fn mount(&mut self, device: &str, mount_point: &str) {
        self.mounts
            .insert((device.to_string(), mount_point.to_string()));
    }

    pub(crate) fn covers(&self, device: &str, mount_point: &str) -> bool {
        self.filesystems.contains(device)
            || self
                .mounts
                .contains(&(device.to_string(), mount_point.to_string()))
    }
}

/// A mount: (device major:minor, mount point, filesystem type).
pub(crate) type Mount = (String, String, String);

/// The watched mounts in `mountinfo` that aren't marked yet.
pub(crate) fn unmarked_mounts(
    mountinfo: &str,
    marked: &Marked,
    watched: impl Fn(&str) -> bool,
) -> Vec<Mount> {
    mountinfo
        .lines()
        .filter_map(parse_mountinfo)
        .filter(|(device, mount_point, fs_type)| {
            watched(fs_type) && !marked.covers(device, mount_point)
        })
        .collect()
}

/// One mountinfo line as a [`Mount`].
pub(crate) fn parse_mountinfo(line: &str) -> Option<Mount> {
    let (left, right) = line.split_once(" - ")?;
    let fields: Vec<&str> = left.split(' ').collect();
    let device = fields.get(2)?.to_string();
    let mount_point = unescape_octal(fields.get(4)?);
    let fs_type = right.split(' ').next()?.to_string();
    Some((device, mount_point, fs_type))
}

/// mountinfo escapes space, tab, newline and backslash as `\NNN`.
fn unescape_octal(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 3 < bytes.len()
            && bytes[i + 1..i + 4]
                .iter()
                .all(|b| (b'0'..=b'7').contains(b))
        {
            let v = (bytes[i + 1] - b'0') * 64 + (bytes[i + 2] - b'0') * 8 + (bytes[i + 3] - b'0');
            out.push(v);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tree(links: &[(i32, i32)]) -> HashMap<i32, Stat> {
        links
            .iter()
            .map(|&(pid, ppid)| {
                (
                    pid,
                    Stat {
                        ppid,
                        start: pid as u64 * 10,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn stat_after_a_tricky_command_name() {
        // Fields 3..: state, ppid, then 16 more before starttime (field 22).
        let line = "42 (a) b (c)) S 7 42 42 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 100";
        assert_eq!(
            parse_stat(line),
            Some(Stat {
                ppid: 7,
                start: 98765
            })
        );
        assert_eq!(parse_stat("nonsense"), None);
        assert_eq!(
            parse_stat("1 (x) S 0 1"),
            None,
            "too short for a start time"
        );
    }

    #[test]
    fn a_subshell_between_known_processes_is_found() {
        // init -> agent(10) -> subshell(20) -> cat(30); only the agent is known.
        let t = tree(&[(10, 1), (20, 10), (30, 20)]);
        let chain = unseen_ancestry(30, |p| p == 10, |p| t.get(&p).copied());
        assert_eq!(
            chain.iter().map(|(p, s)| (*p, s.ppid)).collect::<Vec<_>>(),
            [(20, 10), (30, 20)],
            "oldest first, so each fork's parent is already reported"
        );
    }

    #[test]
    fn nothing_is_unseen_when_the_process_is_known() {
        let t = tree(&[(10, 1), (20, 10)]);
        assert!(unseen_ancestry(20, |_| true, |p| t.get(&p).copied()).is_empty());
    }

    #[test]
    fn the_walk_stops_at_init_exited_parents_and_loops() {
        let t = tree(&[(10, 1), (20, 10)]);
        let all = unseen_ancestry(20, |_| false, |p| t.get(&p).copied());
        assert_eq!(all.iter().map(|(p, _)| *p).collect::<Vec<_>>(), [10, 20]);
        // 20's parent has already exited and can't be read.
        let t = tree(&[(20, 99)]);
        let some = unseen_ancestry(20, |_| false, |p| t.get(&p).copied());
        assert_eq!(some.iter().map(|(p, _)| *p).collect::<Vec<_>>(), [20]);
        // A loop in the data can't hang it.
        let t = tree(&[(5, 6), (6, 5)]);
        assert!(unseen_ancestry(5, |_| false, |p| t.get(&p).copied()).len() <= MAX_DEPTH);
    }

    #[test]
    fn a_pid_reused_after_the_event_is_a_different_process() {
        // Started at the event's second, or earlier: the same process.
        assert!(same_process(5_500, 5));
        assert!(same_process(5_500, 1));
        // Started a second or more after the event: a newer one has the pid.
        assert!(same_process(5_500, 6));
        assert!(!same_process(5_500, 7));
    }

    #[test]
    fn the_least_recently_used_entry_is_dropped_first() {
        let mut lru = Lru::new(3);
        for k in 1..=3 {
            lru.insert(k, k * 10);
        }
        // Using 1 makes 2 the oldest.
        *lru.get_mut(&1).unwrap() += 1;
        lru.insert(4, 40);
        assert_eq!(lru.len(), 3);
        assert_eq!(lru.get(&2), None);
        assert_eq!(lru.get(&1), Some(&11));
        assert_eq!(lru.get(&3), Some(&30));
        assert_eq!(lru.get(&4), Some(&40));
        assert_eq!(lru.remove(&3), Some(30));
        assert_eq!(lru.get(&3), None);
        // Inserting an existing key replaces it without growing.
        lru.insert(1, 100);
        assert_eq!((lru.len(), lru.get(&1)), (2, Some(&100)));
    }

    #[test]
    fn a_busy_handle_survives_a_flood_of_unclosed_ones() {
        let mut lru = Lru::new(100);
        lru.insert(0usize, "log");
        for k in 1..10_000 {
            // Opens whose close never comes.
            lru.insert(k, "failed");
            // The log keeps being written to.
            assert!(lru.get_mut(&0).is_some(), "lost after {k} opens");
        }
        assert_eq!(lru.len(), 100);
        assert!(
            lru.order.len() <= 4 * 100 + 2,
            "queue grew to {}",
            lru.order.len()
        );
    }

    const INFO: &str = "\
24 1 8:1 / / rw - ext4 /dev/sda1 rw
25 24 8:1 /data /srv/data rw - ext4 /dev/sda1 rw
26 24 0:30 / /proc rw - proc proc rw
27 24 7:0 / /snap/core/1 ro - squashfs /dev/loop0 ro";

    fn watched(t: &str) -> bool {
        ["ext4", "squashfs"].contains(&t)
    }

    #[test]
    fn mounts_still_to_mark() {
        let mut marked = Marked::default();
        let names = |m: &[Mount]| m.iter().map(|m| m.1.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(&unmarked_mounts(INFO, &marked, watched)),
            ["/", "/srv/data", "/snap/core/1"],
            "proc is not watched"
        );
        // A filesystem mark covers every mount of the device.
        marked.filesystem("8:1");
        assert_eq!(
            names(&unmarked_mounts(INFO, &marked, watched)),
            ["/snap/core/1"]
        );
        // A mount mark covers only its own mount point.
        let mut marked = Marked::default();
        marked.mount("8:1", "/");
        assert_eq!(
            names(&unmarked_mounts(INFO, &marked, watched)),
            ["/srv/data", "/snap/core/1"]
        );
        // A mount that appears later is picked up on the next look.
        let later = format!("{INFO}\n28 24 8:17 / /mnt/late rw - ext4 /dev/sdb1 rw");
        marked.filesystem("8:1");
        marked.filesystem("7:0");
        assert_eq!(
            names(&unmarked_mounts(&later, &marked, watched)),
            ["/mnt/late"]
        );
    }

    #[test]
    fn mountinfo_lines() {
        let line = r"36 35 98:0 / /mnt/my\040disk rw,noatime master:1 - ext4 /dev/sda1 rw";
        assert_eq!(
            parse_mountinfo(line),
            Some(("98:0".into(), "/mnt/my disk".into(), "ext4".into()))
        );
        assert_eq!(parse_mountinfo("garbage"), None);
    }
}
