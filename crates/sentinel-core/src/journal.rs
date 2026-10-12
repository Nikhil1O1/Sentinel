//! Append-only journal of live events, one JSON object per line. Replaying
//! it through [`crate::Engine::apply`] restores sessions after a restart.

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::{Path, PathBuf};

use sentinel_model::LiveEvent;

/// Rotate to `<name>.1` once the journal passes this size.
const ROTATE_BYTES: u64 = 256 * 1024 * 1024;

pub struct Journal {
    path: PathBuf,
    out: BufWriter<File>,
    written: u64,
}

impl Journal {
    /// Open `path` for appending, creating it (owner-only on Unix) if needed.
    pub fn open(path: &Path) -> std::io::Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let file = open_append(path)?;
        let written = file.metadata()?.len();
        Ok(Self {
            path: path.to_path_buf(),
            out: BufWriter::new(file),
            written,
        })
    }

    pub fn append(&mut self, event: &LiveEvent) -> std::io::Result<()> {
        if matches!(event, LiveEvent::SensorStatus { .. } | LiveEvent::Unknown) {
            return Ok(());
        }
        let mut line = serde_json::to_vec(event)?;
        line.push(b'\n');
        self.out.write_all(&line)?;
        self.written += line.len() as u64;
        if self.written >= ROTATE_BYTES {
            self.rotate()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }

    fn rotate(&mut self) -> std::io::Result<()> {
        self.out.flush()?;
        let mut old = self.path.clone().into_os_string();
        old.push(".1");
        std::fs::rename(&self.path, &old)?;
        self.out = BufWriter::new(open_append(&self.path)?);
        self.written = 0;
        Ok(())
    }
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

/// Read every event in `path` (the rotated file first, if present). A missing
/// file reads as empty; a torn last line, from a crash mid-write, is skipped.
pub fn load(path: &Path) -> std::io::Result<(Vec<LiveEvent>, u64)> {
    let mut events = Vec::new();
    let mut skipped = 0;
    let mut rotated = path.to_path_buf().into_os_string();
    rotated.push(".1");
    for p in [PathBuf::from(rotated), path.to_path_buf()] {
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
                Ok(event) => events.push(event),
            }
        }
    }
    Ok((events, skipped))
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
        let (events, skipped) = load(&path).unwrap();
        assert_eq!(events, vec![ev]);
        assert_eq!(skipped, 1);
        assert!(load(&dir.path().join("missing")).unwrap().0.is_empty());
    }
}
