#[cfg(test)]
mod loom_concurrency {
    use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use loom::sync::Arc;
    use loom::thread;

    /// Loom concurrency model for atomic policy freeze state transitions.
    struct ConcurrentPolicyGate {
        is_incident_frozen: AtomicBool,
        requests_evaluated: AtomicU64,
        requests_blocked: AtomicU64,
    }

    impl ConcurrentPolicyGate {
        fn new() -> Self {
            Self {
                is_incident_frozen: AtomicBool::new(false),
                requests_evaluated: AtomicU64::new(0),
                requests_blocked: AtomicU64::new(0),
            }
        }

        fn evaluate_action(&self) -> bool {
            self.requests_evaluated.fetch_add(1, Ordering::SeqCst);
            if self.is_incident_frozen.load(Ordering::SeqCst) {
                self.requests_blocked.fetch_add(1, Ordering::SeqCst);
                false
            } else {
                true
            }
        }

        fn update_policy_incident_freeze(&self, freeze: bool) {
            self.is_incident_frozen.store(freeze, Ordering::SeqCst);
        }
    }

    #[test]
    fn test_concurrent_policy_freeze_linearizability() {
        loom::model(|| {
            let gate = Arc::new(ConcurrentPolicyGate::new());

            let worker_gate = gate.clone();
            let worker = thread::spawn(move || worker_gate.evaluate_action());

            let updater_gate = gate.clone();
            let updater = thread::spawn(move || {
                updater_gate.update_policy_incident_freeze(true);
            });

            let allowed = worker.join().unwrap();
            updater.join().unwrap();

            let evaluated = gate.requests_evaluated.load(Ordering::SeqCst);
            let blocked = gate.requests_blocked.load(Ordering::SeqCst);

            assert_eq!(evaluated, 1);
            if !allowed {
                assert_eq!(blocked, 1);
            } else {
                assert_eq!(blocked, 0);
            }
        });
    }
}
