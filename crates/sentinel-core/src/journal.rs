//! Append-only journal of live events, one JSON object per line. Replaying
//! it through [`crate::Engine::apply`] restores sessions after a restart.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use sentinel_model::LiveEvent;

/// Rotate once the journal passes this size.
const ROTATE_BYTES: u64 = 256 * 1024 * 1024;
/// Rotated files kept (`<name>.1` is the newest). A session whose start has
/// rotated out of all of them is no longer restored.
const KEEP_ROTATED: u32 = 3;

pub struct Journal {
    path: PathBuf,
    out: BufWriter<File>,
    written: u64,
    rotate_at: u64,
}

impl Journal {
    /// Open `path` for appending, creating it (owner-only on Unix) if needed.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut file = open_append(path)?;
        let mut written = file.metadata()?.len();
        // A crash mid-write leaves a torn last line; end it so the next
        // event starts on a line of its own.
        if written > 0 && !ends_with_newline(path)? {
            file.write_all(b"\n")?;
            written += 1;
        }
        Ok(Self {
            path: path.to_path_buf(),
            out: BufWriter::new(file),
            written,
            rotate_at: ROTATE_BYTES,
        })
    }

    /// Rotate at `bytes` instead of the default, so rotation can be tested
    /// without writing hundreds of megabytes.
    #[cfg(test)]
    fn rotating_at(mut self, bytes: u64) -> Self {
        self.rotate_at = bytes;
        self
    }

    pub fn append(&mut self, event: &LiveEvent) -> std::io::Result<()> {
        if matches!(event, LiveEvent::SensorStatus { .. } | LiveEvent::Unknown) {
            return Ok(());
        }
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        self.out.write_all(&line)?;
        self.written += line.len() as u64;
        if self.written >= self.rotate_at {
            self.rotate()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.out.flush()?;
        for n in (1..KEEP_ROTATED).rev() {
            let _ = std::fs::rename(rotated(&self.path, n), rotated(&self.path, n + 1));
        }
        std::fs::rename(&self.path, rotated(&self.path, 1))?;
        self.out = BufWriter::new(open_append(&self.path)?);
        self.written = 0;
        Ok(())
    }
}

fn rotated(path: &Path, n: u32) -> PathBuf {
    let mut p = path.to_path_buf().into_os_string();
    p.push(format!(".{n}"));
    PathBuf::from(p)
}

fn ends_with_newline(path: &Path) -> std::io::Result<bool> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = File::open(path)?;
    f.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    f.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

fn open_append(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// Call `apply` for every event in `path`, oldest rotated file first,
/// without holding them all in memory. A missing file reads as empty; torn
/// or unknown lines are skipped and counted.
pub fn load(path: &Path, mut apply: impl FnMut(LiveEvent)) -> std::io::Result<u64> {
    let mut skipped = 0;
    let files = (1..=KEEP_ROTATED)
        .rev()
        .map(|n| rotated(path, n))
        .chain(std::iter::once(path.to_path_buf()));
    for p in files {
        let file = match File::open(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        for line in BufReader::new(file).split(b'\n') {
            let line = line?;
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match serde_json::from_slice::<LiveEvent>(&line) {
                Ok(LiveEvent::Unknown) | Err(_) => skipped += 1,
                Ok(event) => apply(event),
            }
        }
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_torn_line() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let mut j = Journal::open(&path).unwrap();
        let ev = LiveEvent::SessionEnded {
            session_id: uuid::Uuid::now_v7(),
            ts: 5,
        };
        j.append(&ev).unwrap();
        j.append(&LiveEvent::SensorStatus {
            running: true,
            message: None,
        })
        .unwrap();
        j.flush().unwrap();
        drop(j);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"type\":\"session_en")
            .unwrap();
        let mut events = vec![];
        let skipped = load(&path, |e| events.push(e)).unwrap();
        assert_eq!(events, vec![ev.clone()]);
        assert_eq!(skipped, 1);

        // Reopening after the torn line keeps the next event intact.
        let mut j = Journal::open(&path).unwrap();
        j.append(&ev).unwrap();
        j.flush().unwrap();
        let mut events = vec![];
        let skipped = load(&path, |e| events.push(e)).unwrap();
        assert_eq!((events.len(), skipped), (2, 1));

        let mut none = 0;
        load(&dir.path().join("missing"), |_| none += 1).unwrap();
        assert_eq!(none, 0);
    }

    fn ended(ts: i64) -> LiveEvent {
        LiveEvent::SessionEnded {
            session_id: uuid::Uuid::now_v7(),
            ts,
        }
    }

    fn timestamps(path: &Path) -> Vec<i64> {
        let mut seen = vec![];
        load(path, |e| {
            if let LiveEvent::SessionEnded { ts, .. } = e {
                seen.push(ts)
            }
        })
        .unwrap();
        seen
    }

    #[test]
    fn rotates_when_full_and_load_reads_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let mut j = Journal::open(&path).unwrap().rotating_at(1);
        for ts in 1..=3 {
            j.append(&ended(ts)).unwrap();
        }
        j.flush().unwrap();
        // Every append crossed the limit, so each event sits in its own file.
        assert!(rotated(&path, 1).exists() && rotated(&path, 2).exists());
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        assert_eq!(timestamps(&path), vec![1, 2, 3]);
    }

    #[test]
    fn only_the_newest_rotated_files_are_kept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let mut j = Journal::open(&path).unwrap().rotating_at(1);
        for ts in 1..=6 {
            j.append(&ended(ts)).unwrap();
        }
        j.flush().unwrap();
        assert!(!rotated(&path, KEEP_ROTATED + 1).exists());
        assert_eq!(timestamps(&path), vec![4, 5, 6]);
    }

    #[test]
    fn reopening_counts_what_is_already_there() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("journal.jsonl");
        let mut j = Journal::open(&path).unwrap();
        j.append(&ended(1)).unwrap();
        j.flush().unwrap();
        drop(j);
        let size = std::fs::metadata(&path).unwrap().len();
        // The old size counts towards the limit, so the next append rotates.
        let mut j = Journal::open(&path).unwrap().rotating_at(size + 1);
        j.append(&ended(2)).unwrap();
        j.flush().unwrap();
        assert!(rotated(&path, 1).exists());
        assert_eq!(timestamps(&path), vec![1, 2]);
    }
}
