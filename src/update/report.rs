use crate::DatabaseError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceUpdate {
    pub id: String,
    pub records: usize,
}

#[derive(Debug)]
pub struct SourceFailure {
    pub id: String,
    pub error: DatabaseError,
    /// `true` if the previous copy is still being served.
    pub retained: bool,
}

/// Outcome of [`crate::VpnDetector::update_databases`].
#[derive(Debug, Default)]
pub struct UpdateReport {
    pub updated: Vec<SourceUpdate>,
    pub unchanged: Vec<SourceUpdate>,
    pub failed: Vec<SourceFailure>,
}

impl UpdateReport {
    pub fn is_complete(&self) -> bool {
        self.failed.is_empty()
    }
}
