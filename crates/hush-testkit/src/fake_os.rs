//! Deterministic in-memory `FakeOsApi` implementing `hush_core::os_api::OsApi`.
//!
//! Allows full unit, boundary, foreign-write, and fault-injection testing of Hush logic on any OS.

use std::cell::RefCell;
use std::collections::BTreeMap;

use hush_core::os_api::{OsApi, OsError};
use hush_core::types::{
    CreationTime, IoPriority, MemoryPriority, MemoryStats, Pid, PriorityClass, ProcessAttributes,
    ProcessIdentity, QosState,
};

/// Simulated process entry inside `FakeOsApi`.
#[derive(Debug, Clone)]
pub struct FakeProcess {
    pub identity: ProcessIdentity,
    pub image_name: String,
    pub attributes: ProcessAttributes,
    pub access_denied: bool,
}

/// Deterministic, interior-mutable fake OS state for unit and adversarial testing.
#[derive(Debug)]
pub struct FakeOsApi {
    state: RefCell<FakeOsState>,
}

#[derive(Debug)]
struct FakeOsState {
    self_pid: Pid,
    now_ms: u64,
    memory: MemoryStats,
    foreground_pid: Option<Pid>,
    self_test_should_fail: bool,
    trim_called_count: u32,
    fail_next_qos: Option<OsError>,
    fail_next_mem: Option<OsError>,
    fail_next_prio: Option<OsError>,
    fail_next_io: Option<OsError>,
    processes: BTreeMap<Pid, FakeProcess>,
}

impl FakeOsApi {
    /// Creates a new fake OS instance with healthy default memory stats (2 MB Private WS).
    pub fn new(self_pid: Pid) -> Self {
        Self {
            state: RefCell::new(FakeOsState {
                self_pid,
                now_ms: 1_000,
                memory: MemoryStats {
                    private_bytes: 2_500_000,
                    private_working_set_bytes: 2_000_000,
                },
                foreground_pid: None,
                self_test_should_fail: false,
                trim_called_count: 0,
                fail_next_qos: None,
                fail_next_mem: None,
                fail_next_prio: None,
                fail_next_io: None,
                processes: BTreeMap::new(),
            }),
        }
    }

    /// Registers a simulated process with normal default scheduling attributes.
    pub fn spawn_process(&self, pid: Pid, ctime: CreationTime, image_name: &str) {
        self.spawn_process_with_attrs(
            pid,
            ctime,
            image_name,
            ProcessAttributes {
                priority: PriorityClass::Normal,
                qos: QosState::SYSTEM_MANAGED,
                memory_priority: MemoryPriority::Normal,
                io_priority: IoPriority::Normal,
            },
        );
    }

    /// Registers a simulated process with custom initial attributes (tests INV-6 non-default restore).
    pub fn spawn_process_with_attrs(
        &self,
        pid: Pid,
        ctime: CreationTime,
        image_name: &str,
        attributes: ProcessAttributes,
    ) {
        let mut st = self.state.borrow_mut();
        st.processes.insert(
            pid,
            FakeProcess {
                identity: ProcessIdentity { pid, ctime },
                image_name: image_name.to_owned(),
                attributes,
                access_denied: false,
            },
        );
    }

    /// Simulates a process exiting (removing it from the active table).
    pub fn kill_process(&self, pid: Pid) {
        self.state.borrow_mut().processes.remove(&pid);
    }

    /// Marks a simulated process as inaccessible (`ACCESS_DENIED`).
    pub fn set_access_denied(&self, pid: Pid, denied: bool) {
        if let Some(proc_entry) = self.state.borrow_mut().processes.get_mut(&pid) {
            proc_entry.access_denied = denied;
        }
    }

    /// Simulates an external program (e.g., Task Manager or Chrome) changing a process's `QoS`.
    pub fn external_set_qos(&self, pid: Pid, qos: QosState) {
        if let Some(proc_entry) = self.state.borrow_mut().processes.get_mut(&pid) {
            proc_entry.attributes.qos = qos.normalized_execution_speed();
        }
    }

    /// Simulates an external program changing a process's `MemoryPriority`.
    pub fn external_set_memory_priority(&self, pid: Pid, memory_priority: MemoryPriority) {
        if let Some(proc_entry) = self.state.borrow_mut().processes.get_mut(&pid) {
            proc_entry.attributes.memory_priority = memory_priority;
        }
    }

    /// Simulates an external program changing a process's `PriorityClass`.
    pub fn external_set_priority_class(&self, pid: Pid, priority: PriorityClass) {
        if let Some(proc_entry) = self.state.borrow_mut().processes.get_mut(&pid) {
            proc_entry.attributes.priority = priority;
        }
    }

    /// Simulates an external program changing a process's `IoPriority`.
    pub fn external_set_io_priority(&self, pid: Pid, io_priority: IoPriority) {
        if let Some(proc_entry) = self.state.borrow_mut().processes.get_mut(&pid) {
            proc_entry.attributes.io_priority = io_priority;
        }
    }

    /// Injects a one-shot failure for the next `set_io_priority` call.
    pub fn fail_next_io_priority(&self, err: OsError) {
        self.state.borrow_mut().fail_next_io = Some(err);
    }

    /// Reads the current simulated attributes of `pid` without going through `OsApi`.
    pub fn inspect_attributes(&self, pid: Pid) -> Option<ProcessAttributes> {
        self.state
            .borrow()
            .processes
            .get(&pid)
            .map(|p| p.attributes)
    }

    /// Injects a one-shot OS error on the next `set_qos` call.
    pub fn fail_next_qos(&self, err: OsError) {
        self.state.borrow_mut().fail_next_qos = Some(err);
    }

    /// Injects a one-shot OS error on the next `set_memory_priority` call.
    pub fn fail_next_memory_priority(&self, err: OsError) {
        self.state.borrow_mut().fail_next_mem = Some(err);
    }

    /// Injects a one-shot OS error on the next `set_priority_class` call.
    pub fn fail_next_priority_class(&self, err: OsError) {
        self.state.borrow_mut().fail_next_prio = Some(err);
    }

    /// Advances the monotonic clock by `delta_ms`.
    pub fn advance_ms(&self, delta_ms: u64) {
        let mut st = self.state.borrow_mut();
        st.now_ms = st.now_ms.saturating_add(delta_ms);
    }

    /// Sets the currently active foreground window PID.
    pub fn set_foreground(&self, pid: Option<Pid>) {
        self.state.borrow_mut().foreground_pid = pid;
    }

    /// Overrides the reported agent memory statistics (to test ceiling triggers).
    pub fn set_memory_stats(&self, memory: MemoryStats) {
        self.state.borrow_mut().memory = memory;
    }

    /// Configures whether `self_test_own_qos_roundtrip()` should fail.
    pub fn set_self_test_fail(&self, fail: bool) {
        self.state.borrow_mut().self_test_should_fail = fail;
    }

    /// Returns how many times `trim_own_working_set_once()` was invoked.
    pub fn trim_called_count(&self) -> u32 {
        self.state.borrow().trim_called_count
    }
}

impl OsApi for FakeOsApi {
    fn current_pid(&self) -> Pid {
        self.state.borrow().self_pid
    }

    fn monotonic_ms(&self) -> u64 {
        self.state.borrow().now_ms
    }

    fn current_memory_stats(&self) -> Result<MemoryStats, OsError> {
        Ok(self.state.borrow().memory)
    }

    fn trim_own_working_set_once(&self) -> Result<(), OsError> {
        let mut st = self.state.borrow_mut();
        st.trim_called_count = st.trim_called_count.saturating_add(1);
        Ok(())
    }

    fn foreground_pid(&self) -> Option<Pid> {
        self.state.borrow().foreground_pid
    }

    fn process_identity(&self, pid: Pid) -> Result<ProcessIdentity, OsError> {
        let st = self.state.borrow();
        let proc_entry = st.processes.get(&pid).ok_or(OsError::ProcessExited)?;
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        Ok(proc_entry.identity)
    }

    fn process_image_name(&self, pid: Pid) -> Result<String, OsError> {
        let st = self.state.borrow();
        let proc_entry = st.processes.get(&pid).ok_or(OsError::ProcessExited)?;
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        Ok(proc_entry.image_name.clone())
    }

    fn capture_attributes(&self, identity: ProcessIdentity) -> Result<ProcessAttributes, OsError> {
        let st = self.state.borrow();
        let proc_entry = st
            .processes
            .get(&identity.pid)
            .ok_or(OsError::ProcessExited)?;
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        if proc_entry.identity.ctime != identity.ctime {
            return Err(OsError::ProcessExited);
        }
        Ok(proc_entry.attributes)
    }

    fn set_qos(&self, identity: ProcessIdentity, qos: QosState) -> Result<(), OsError> {
        let mut st = self.state.borrow_mut();
        if let Some(err) = st.fail_next_qos.take() {
            return Err(err);
        }
        let proc_entry = st
            .processes
            .get_mut(&identity.pid)
            .ok_or(OsError::ProcessExited)?;
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        if proc_entry.identity.ctime != identity.ctime {
            return Err(OsError::ProcessExited);
        }
        proc_entry.attributes.qos = qos.normalized_execution_speed();
        Ok(())
    }

    fn set_memory_priority(
        &self,
        identity: ProcessIdentity,
        memory_priority: MemoryPriority,
    ) -> Result<(), OsError> {
        let mut st = self.state.borrow_mut();
        if let Some(err) = st.fail_next_mem.take() {
            return Err(err);
        }
        let proc_entry = st
            .processes
            .get_mut(&identity.pid)
            .ok_or(OsError::ProcessExited)?;
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        if proc_entry.identity.ctime != identity.ctime {
            return Err(OsError::ProcessExited);
        }
        proc_entry.attributes.memory_priority = memory_priority;
        Ok(())
    }

    fn set_priority_class(
        &self,
        identity: ProcessIdentity,
        priority: PriorityClass,
    ) -> Result<(), OsError> {
        let mut st = self.state.borrow_mut();
        if let Some(err) = st.fail_next_prio.take() {
            return Err(err);
        }
        let proc_entry = st
            .processes
            .get_mut(&identity.pid)
            .ok_or(OsError::ProcessExited)?;
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        if proc_entry.identity.ctime != identity.ctime {
            return Err(OsError::ProcessExited);
        }
        proc_entry.attributes.priority = priority;
        Ok(())
    }

    fn set_io_priority(
        &self,
        identity: ProcessIdentity,
        io_priority: IoPriority,
    ) -> Result<(), OsError> {
        let mut st = self.state.borrow_mut();
        if let Some(err) = st.fail_next_io.take() {
            return Err(err);
        }
        let proc_entry = st
            .processes
            .get_mut(&identity.pid)
            .ok_or(OsError::ProcessExited)?;
        if proc_entry.identity != identity {
            return Err(OsError::ProcessExited);
        }
        if proc_entry.access_denied {
            return Err(OsError::AccessDenied);
        }
        proc_entry.attributes.io_priority = io_priority;
        Ok(())
    }

    fn self_test_own_qos_roundtrip(&self) -> Result<(), OsError> {
        if self.state.borrow().self_test_should_fail {
            Err(OsError::System {
                code: 5,
                context: "self_test_own_qos_roundtrip",
            })
        } else {
            Ok(())
        }
    }
}
