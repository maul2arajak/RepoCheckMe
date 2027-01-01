use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, Semaphore};

const MAX_CONCURRENT_JOBS: usize = 2;
const MAX_STORED_JOBS: usize = 50;
const MAX_PENDING_JOBS: usize = 10;

#[derive(Clone)]
pub struct JobRecord {
    pub id: String,
    pub target: String,
    pub source: String,
    pub status: String,
    pub created_at: u64,
    pub finished_at: Option<u64>,
    pub error: Option<String>,
    pub result: Option<Value>,
}

impl JobRecord {
    pub fn to_summary(&self) -> Value {
        json!({
            "job_id": self.id,
            "target": self.target,
            "source": self.source,
            "status": self.status,
            "created_at": self.created_at,
            "finished_at": self.finished_at,
            "error": self.error,
            "risk_score": self.result.as_ref().and_then(|r| r["risk_score"].as_u64()),
            "verdict": self.result.as_ref().and_then(|r| r["verdict"].as_str()),
        })
    }

    pub fn to_detail(&self) -> Value {
        let mut out = self.to_summary();
        out["result"] = self.result.clone().unwrap_or(Value::Null);
        out
    }
}

#[derive(Clone)]
pub struct JobQueue {
    inner: Arc<Mutex<JobStore>>,
    permits: Arc<Semaphore>,
}

struct JobStore {
    order: VecDeque<String>,
    items: HashMap<String, JobRecord>,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl JobQueue {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(JobStore {
                order: VecDeque::new(),
                items: HashMap::new(),
            })),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
        }
    }

    pub async fn enqueue<F, Fut>(
        &self,
        target: String,
        source: String,
        task: F,
    ) -> Option<JobRecord>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<Value, String>> + Send + 'static,
    {
        let created_at = now_epoch_secs();
        let record = {
            let mut store = self.inner.lock().await;
            let pending = store
                .items
                .values()
                .filter(|j| j.finished_at.is_none())
                .count();
            if pending >= MAX_PENDING_JOBS {
                return None;
            }
            let mut random = [0u8; 16];
            getrandom::fill(&mut random).expect("sumber acak sistem tidak tersedia");
            let hex: String = random.iter().map(|b| format!("{b:02x}")).collect();
            let id = format!("job_{hex}");
            let rec = JobRecord {
                id: id.clone(),
                target,
                source,
                status: "queued".into(),
                created_at,
                finished_at: None,
                error: None,
                result: None,
            };
            store.order.push_front(id.clone());
            store.items.insert(id, rec.clone());
            while store.order.len() > MAX_STORED_JOBS {
                if let Some(old_id) = store.order.pop_back() {
                    store.items.remove(&old_id);
                }
            }
            rec
        };

        let queue = self.clone();
        let job_id = record.id.clone();
        tokio::spawn(async move {
            let Ok(_permit) = queue.permits.acquire().await else {
                return;
            };
            {
                let mut store = queue.inner.lock().await;
                if let Some(item) = store.items.get_mut(&job_id) {
                    item.status = "running".into();
                }
            }
            let outcome = task().await;
            let mut store = queue.inner.lock().await;
            if let Some(item) = store.items.get_mut(&job_id) {
                item.finished_at = Some(now_epoch_secs());
                match outcome {
                    Ok(val) => {
                        item.status = "completed".into();
                        item.result = Some(val);
                    }
                    Err(msg) => {
                        item.status = "failed".into();
                        item.error = Some(msg);
                    }
                }
            }
        });

        Some(record)
    }

    pub async fn get(&self, id: &str) -> Option<JobRecord> {
        self.inner.lock().await.items.get(id).cloned()
    }

    pub async fn list_recent(&self) -> Vec<Value> {
        let store = self.inner.lock().await;
        store
            .order
            .iter()
            .filter_map(|id| store.items.get(id).map(JobRecord::to_summary))
            .collect()
    }
}
