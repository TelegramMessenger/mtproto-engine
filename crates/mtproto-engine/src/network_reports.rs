use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use mio::Waker;

/// The host's reports about the network, numbered, and the newest one that a session's answer from a
/// server disproved. A host can miss the network's return; without this every session of the engine
/// would have to find it out with an offline probe of its own.
#[derive(Debug, Default)]
pub struct NetworkReports {
    issued: AtomicU64,
    disproved: AtomicU64,
    wakers: Mutex<Vec<Arc<Waker>>>,
}

impl NetworkReports {
    /// A worker to wake when a report is disproved.
    pub fn add_waker(&self, waker: Arc<Waker>) {
        if let Ok(mut wakers) = self.wakers.lock() {
            wakers.push(waker);
        }
    }

    /// The number of a new report.
    pub fn issue(&self) -> u64 {
        self.issued.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// A session that heard `report` heard a server after it.
    pub fn disprove(&self, report: u64) {
        if self.disproved.fetch_max(report, Ordering::SeqCst) < report
            && let Ok(wakers) = self.wakers.lock()
        {
            for waker in wakers.iter() {
                let _ = waker.wake();
            }
        }
    }

    pub fn is_disproved(&self, report: u64) -> bool {
        self.disproved.load(Ordering::SeqCst) >= report
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disproving_a_report_leaves_newer_ones_standing() {
        let reports = NetworkReports::default();
        let first = reports.issue();
        assert!(!reports.is_disproved(first));
        let second = reports.issue();
        reports.disprove(first);
        assert!(reports.is_disproved(first));
        assert!(!reports.is_disproved(second));
        reports.disprove(second);
        reports.disprove(first);
        assert!(reports.is_disproved(second));
    }
}
