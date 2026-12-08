use undertow_collector::{EventSink, TraceEvent, TraceProcess};
use undertow_store::EventSender;

pub struct StoreSink {
    sender: EventSender,
}

impl StoreSink {
    pub fn new(sender: EventSender) -> Self {
        Self { sender }
    }
}

impl EventSink for StoreSink {
    fn emit(&mut self, event: TraceEvent) -> bool {
        self.sender.send_event(event)
    }

    fn register_process(&mut self, process: TraceProcess) -> bool {
        self.sender.send_process(process)
    }

    fn failed(&self) -> bool {
        self.sender.failed()
    }
}
