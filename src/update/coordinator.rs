use std::sync::Arc;
use std::time::SystemTime;

use futures_util::{StreamExt, stream};

use super::{SourceFailure, SourceUpdate, UpdateReport};
use crate::database::{Fetched, VpnDatabase, blocking};
use crate::detector::in_background;
use crate::snapshot::Snapshot;
use crate::storage::{Lock, Stored};
use crate::{DatabaseError, Error, VpnDetector};

const CONCURRENT_DOWNLOADS: usize = 4;

struct Job {
    database: Arc<dyn VpnDatabase>,
    id: String,
    old: Option<Stored>,
}

type Answer = (Job, Result<Fetched, DatabaseError>);

async fn fetch(job: Job) -> Answer {
    let revision = job.old.as_ref().and_then(|s| s.revision.as_deref());
    let result = job.database.fetch(revision).await;
    (job, result)
}

impl VpnDetector {
    /// Downloads every remote database, persists them and swaps the new data in.
    ///
    /// A failing database keeps its previous copy and is listed in the report.
    /// On `Err` nothing changes. Needs a tokio runtime.
    ///
    /// Safe to run in a busy server: lookups continue on the old data, and reading,
    /// parsing and indexing happen on tokio's blocking threads.
    pub async fn update_databases(&self) -> Result<UpdateReport, Error> {
        let this = self.clone();
        let (lock, jobs) = blocking(move || this.begin_update()).await??;
        let answers: Vec<Answer> = stream::iter(jobs.into_iter().map(fetch))
            .buffered(CONCURRENT_DOWNLOADS)
            .collect()
            .await;
        let this = self.clone();
        // The lock moves along: if the caller stops waiting, this part still completes.
        blocking(move || this.finish_update(lock, answers)).await?
    }

    fn begin_update(&self) -> Result<(Lock, Vec<Job>), Error> {
        let config = &self.inner.config;
        if config.offline {
            return Err(Error::Offline);
        }
        let Some(store) = &config.store else {
            return Err(Error::Offline);
        };
        // Held until the end; also rejects a second update in this process.
        let lock = store.lock()?;
        // A damaged cache must not block the update that repairs it.
        let previous = in_background(|| store.load())
            .unwrap_or_default()
            .unwrap_or_default();

        let jobs = config
            .remote
            .iter()
            .map(|database| {
                let id = database.info().id;
                let old = previous.iter().find(|s| s.dataset.info().id == id).cloned();
                Job {
                    database: Arc::clone(database),
                    id,
                    old,
                }
            })
            .collect();
        Ok((lock, jobs))
    }

    fn finish_update(&self, _lock: Lock, answers: Vec<Answer>) -> Result<UpdateReport, Error> {
        let config = &self.inner.config;
        let Some(store) = &config.store else {
            return Err(Error::Offline);
        };
        let mut report = UpdateReport::default();
        let mut entries: Vec<Stored> = Vec::new();
        for (Job { id, old, .. }, result) in answers {
            let summary = |s: &Stored| SourceUpdate {
                id: id.clone(),
                records: s.dataset.networks().len(),
            };
            let error = match result {
                Ok(Fetched::Updated { dataset, revision }) if dataset.info().id == id => {
                    let new = Stored {
                        dataset,
                        revision,
                        updated: SystemTime::now(),
                    };
                    report.updated.push(summary(&new));
                    entries.push(new);
                    continue;
                }
                Ok(Fetched::NotModified) if old.is_some() => {
                    if let Some(mut old) = old {
                        old.updated = SystemTime::now();
                        report.unchanged.push(summary(&old));
                        entries.push(old);
                    }
                    continue;
                }
                Ok(_) => DatabaseError::Custom {
                    id: id.clone(),
                    source: "fetch returned a mismatched id, or NotModified with no cache".into(),
                },
                Err(error) => error,
            };
            report.failed.push(SourceFailure {
                id,
                error,
                retained: old.is_some(),
            });
            entries.extend(old);
        }

        if config.strict && !report.failed.is_empty() {
            return Err(Error::Update(report.failed));
        }
        if !report.updated.is_empty() {
            let sources = self.lock_sources();
            // Build first: if it fails, neither disk nor memory changes.
            let snapshot = in_background(|| Snapshot::build(&entries, &sources, config.max_age))?;
            store.save(&entries)?;
            self.publish(snapshot);
        } else if !entries.is_empty() {
            // Nothing new upstream, but the data is confirmed current, and another process
            // may have refreshed the shared cache since this one loaded it.
            let sources = self.lock_sources();
            let snapshot = in_background(|| Snapshot::build(&entries, &sources, config.max_age))?;
            store.touch(&entries)?;
            self.publish(snapshot);
        }
        Ok(report)
    }
}
