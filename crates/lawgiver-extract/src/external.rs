use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lawgiver_core::extractor::{ExtractInput, Extractor, FactSink};
use lawgiver_core::facts::{RawValue, REL_FILE, REL_LOADED_POLICY};
use lawgiver_core::CoreError;
use serde::Deserialize;
use serde_json::Value;

use crate::ExternalExtractorSpec;

// 30s per-file cap allows cold Python/Node/JVM script startup (~200-800ms) with wide headroom
// while bounding runaway or hung external extractors deterministically.
const EXTERNAL_EXTRACTOR_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
struct ExternalFactJson {
    relation: String,
    args: Vec<Value>,
}

fn json_to_raw_value(v: Value) -> Result<RawValue, String> {
    match v {
        Value::Bool(b) => Ok(RawValue::Bool(b)),
        Value::Number(n) => n
            .as_i64()
            .map(RawValue::Int)
            .ok_or_else(|| format!("numeric fact argument `{n}` must be a 64-bit integer")),
        Value::String(s) => Ok(RawValue::Str(s)),
        other => Err(format!(
            "unsupported fact argument `{other}` (expected string, integer, or boolean)"
        )),
    }
}

#[cfg(windows)]
mod win_job {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::{Child, Command};

    type Handle = *mut c_void;

    const CREATE_SUSPENDED: u32 = 0x0000_0004;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: u32 = 9;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;
    const THREAD_SUSPEND_RESUME: u32 = 0x0002;

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[repr(C)]
    struct ThreadEntry32 {
        dw_size: u32,
        cnt_usage: u32,
        th32_thread_id: u32,
        th32_owner_process_id: u32,
        tp_base_pri: i32,
        tp_delta_pri: i32,
        dw_flags: u32,
    }

    unsafe extern "system" {
        fn CreateJobObjectW(job_attributes: *const c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(
            job: Handle,
            info_class: u32,
            info: *const c_void,
            info_len: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn OpenThread(desired_access: u32, inherit_handle: i32, thread_id: u32) -> Handle;
        fn ResumeThread(thread: Handle) -> u32;
    }

    pub struct JobGuard {
        handle: Handle,
    }

    impl JobGuard {
        pub fn attach_raw(process_handle: Handle) -> Result<Self, String> {
            if process_handle.is_null() {
                return Err("process handle is null".into());
            }
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if handle.is_null() {
                    return Err("CreateJobObjectW failed".into());
                }
                let mut info = JobObjectExtendedLimitInformation::default();
                info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok_set = SetInformationJobObject(
                    handle,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                    (&info as *const JobObjectExtendedLimitInformation).cast::<c_void>(),
                    size_of::<JobObjectExtendedLimitInformation>() as u32,
                );
                if ok_set == 0 {
                    CloseHandle(handle);
                    return Err("SetInformationJobObject failed".into());
                }
                let ok_assign = AssignProcessToJobObject(handle, process_handle);
                if ok_assign == 0 {
                    CloseHandle(handle);
                    return Err("AssignProcessToJobObject failed".into());
                }
                Ok(Self { handle })
            }
        }

        pub fn terminate(&self) {
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
            }
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
                let _ = CloseHandle(self.handle);
            }
        }
    }

    /// Spawns `cmd` suspended, attaches the child to a Windows Job Object BEFORE any
    /// user code executes, and resumes the primary thread only after containment succeeds.
    pub fn spawn_contained(cmd: &mut Command) -> Result<(Child, JobGuard), String> {
        cmd.creation_flags(CREATE_SUSPENDED);
        let mut child = cmd.spawn().map_err(|err| format!("spawn failed: {err}"))?;
        let job = match JobGuard::attach_raw(child.as_raw_handle().cast()) {
            Ok(j) => j,
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("failed to contain extractor in Job Object: {err}"));
            }
        };
        if let Err(err) = resume_process_threads(child.id()) {
            job.terminate();
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("failed to resume contained extractor: {err}"));
        }
        Ok((child, job))
    }

    fn resume_process_threads(pid: u32) -> Result<(), String> {
        let invalid: Handle = (-1isize) as Handle;
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snap.is_null() || snap == invalid {
                return Err("CreateToolhelp32Snapshot failed".into());
            }
            let mut entry = ThreadEntry32 {
                dw_size: size_of::<ThreadEntry32>() as u32,
                cnt_usage: 0,
                th32_thread_id: 0,
                th32_owner_process_id: 0,
                tp_base_pri: 0,
                tp_delta_pri: 0,
                dw_flags: 0,
            };
            let mut resumed = 0usize;
            if Thread32First(snap, &mut entry) != 0 {
                loop {
                    if entry.th32_owner_process_id == pid {
                        let th = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32_thread_id);
                        if !th.is_null() {
                            if ResumeThread(th) != u32::MAX {
                                resumed += 1;
                            }
                            CloseHandle(th);
                        }
                    }
                    entry.dw_size = size_of::<ThreadEntry32>() as u32;
                    if Thread32Next(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
            if resumed == 0 {
                Err(format!("no suspended threads found for pid {pid}"))
            } else {
                Ok(())
            }
        }
    }

    #[cfg(test)]
    pub fn is_process_running(pid: u32) -> bool {
        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;

        unsafe extern "system" {
            fn OpenProcess(desired_access: u32, inherit_handle: i32, process_id: u32) -> Handle;
            fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
        }

        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE
        }
    }
}

pub(super) struct OwnedProcess {
    pub(super) child: std::process::Child,
    #[cfg(windows)]
    job: win_job::JobGuard,
}

impl OwnedProcess {
    pub(super) fn spawn(cmd: &mut Command) -> Result<Self, String> {
        #[cfg(windows)]
        {
            let (child, job) = win_job::spawn_contained(cmd)?;
            Ok(Self { child, job })
        }
        #[cfg(not(windows))]
        {
            let child = cmd.spawn().map_err(|err| format!("spawn failed: {err}"))?;
            Ok(Self { child })
        }
    }

    fn terminate(&mut self) {
        #[cfg(windows)]
        self.job.terminate();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for OwnedProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

/// Runs a user-configured external command to extract canonical JSON facts for any
/// additional language without recompiling `lawgiver`.
///
/// Protocol:
/// - Invokes `<command...> <rel_path>` with file source on stdin.
/// - Reads stdout as a JSON array of `{ "relation": "...", "args": [...] }` objects.
pub struct ExternalExtractor {
    spec: ExternalExtractorSpec,
}

impl ExternalExtractor {
    pub fn new(spec: ExternalExtractorSpec) -> Result<Self, CoreError> {
        if spec.command.is_empty() {
            return Err(CoreError::Extract {
                path: spec.id.clone(),
                message: "external extractor `command` must contain at least one executable".into(),
            });
        }
        Ok(Self { spec })
    }
}

impl Extractor for ExternalExtractor {
    fn id(&self) -> &str {
        &self.spec.id
    }

    fn version(&self) -> &str {
        &self.spec.version
    }

    fn domain(&self) -> lawgiver_core::facts::RelationDomain {
        self.spec.domain
    }

    fn language(&self) -> &str {
        &self.spec.language
    }

    fn extensions(&self) -> &[String] {
        &self.spec.extensions
    }

    fn emits(&self) -> &[String] {
        &self.spec.emits
    }

    fn extract(&self, input: &ExtractInput<'_>, facts: &mut FactSink<'_>) -> Result<(), CoreError> {
        self.extract_with_timeout(input, EXTERNAL_EXTRACTOR_TIMEOUT, facts)
    }
}

impl ExternalExtractor {
    fn extract_with_timeout(
        &self,
        input: &ExtractInput<'_>,
        timeout: Duration,
        facts: &mut FactSink<'_>,
    ) -> Result<(), CoreError> {
        let program = &self.spec.command[0];
        let args = &self.spec.command[1..];
        let mut cmd = Command::new(program);
        cmd.args(args)
            .arg(input.rel_path)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(dir) = &self.spec.work_dir {
            cmd.current_dir(dir);
        }
        let mut proc = OwnedProcess::spawn(&mut cmd).map_err(|err| CoreError::Extract {
            path: input.rel_path.to_owned(),
            message: format!("failed to launch external extractor `{program}`: {err}"),
        })?;

        // Write stdin and drain stdout/stderr concurrently over channels so large payloads
        // cannot deadlock and the overall deadline remains enforced even if a descendant
        // process inherits and holds open a pipe after the direct child exits.
        let source_bytes = input.source.as_bytes().to_vec();
        if let Some(mut stdin) = proc.child.stdin.take() {
            thread::spawn(move || {
                let _ = stdin.write_all(&source_bytes);
            });
        }
        let (stdout_tx, stdout_rx) = mpsc::sync_channel::<Vec<u8>>(1);
        if let Some(mut stdout) = proc.child.stdout.take() {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stdout.read_to_end(&mut buf);
                let _ = stdout_tx.send(buf);
            });
        } else {
            let _ = stdout_tx.send(Vec::new());
        }
        let (stderr_tx, stderr_rx) = mpsc::sync_channel::<Vec<u8>>(1);
        if let Some(mut stderr) = proc.child.stderr.take() {
            thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stderr.read_to_end(&mut buf);
                let _ = stderr_tx.send(buf);
            });
        } else {
            let _ = stderr_tx.send(Vec::new());
        }

        let deadline = Instant::now() + timeout;
        let timeout_err = || CoreError::Extract {
            path: input.rel_path.to_owned(),
            message: format!(
                "external extractor `{program}` timed out after {}ms",
                timeout.as_millis()
            ),
        };

        let status = loop {
            match proc.child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        proc.terminate();
                        return Err(timeout_err());
                    }
                    thread::sleep(Duration::from_millis(10));
                }
                Err(err) => {
                    proc.terminate();
                    return Err(CoreError::Extract {
                        path: input.rel_path.to_owned(),
                        message: format!("external extractor `{program}` wait failed: {err}"),
                    });
                }
            }
        };

        let stdout_bytes =
            match stdout_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(bytes) => bytes,
                Err(_) => {
                    proc.terminate();
                    return Err(timeout_err());
                }
            };
        let stderr_bytes =
            match stderr_rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(bytes) => bytes,
                Err(_) => {
                    proc.terminate();
                    return Err(timeout_err());
                }
            };

        if !status.success() {
            let stderr = String::from_utf8_lossy(&stderr_bytes);
            return Err(CoreError::Extract {
                path: input.rel_path.to_owned(),
                message: format!(
                    "external extractor `{program}` exited with {status}: {}",
                    stderr.trim()
                ),
            });
        }

        let raw_json: Vec<ExternalFactJson> =
            serde_json::from_slice(&stdout_bytes).map_err(|err| CoreError::Extract {
                path: input.rel_path.to_owned(),
                message: format!(
                    "external extractor `{program}` returned invalid JSON facts: {err}"
                ),
            })?;

        if !raw_json.iter().any(|item| item.relation == REL_FILE) {
            facts.push(REL_FILE, || {
                vec![
                    RawValue::str(input.rel_path),
                    RawValue::str(&self.spec.language),
                ]
            });
        }
        for item in raw_json {
            // Check every row, so a broken extractor fails with every law set.
            let args = item
                .args
                .into_iter()
                .map(json_to_raw_value)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|message| CoreError::Extract {
                    path: input.rel_path.to_owned(),
                    message,
                })?;
            // Only the workspace loader can attest that a policy contributed a law.
            if item.relation != REL_LOADED_POLICY {
                facts.push(&item.relation, || args);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_applies_through_pipe_draining_and_terminates_descendant() {
        let dir = tempfile::tempdir().expect("tempdir");
        let pid_file = dir.path().join("descendant.pid");
        let pid_file_s = pid_file.to_string_lossy().to_string();

        #[cfg(windows)]
        let (command, timeout) = {
            let script = dir.path().join("spawn_desc.ps1");
            std::fs::write(
                &script,
                format!(
                    "$p = Start-Process -NoNewWindow -PassThru ping -ArgumentList '-n','30','127.0.0.1'\r\n\
                     Set-Content -Path '{}' -Value $p.Id -NoNewline\r\n\
                     exit 0\r\n",
                    pid_file_s.replace('\'', "''")
                ),
            )
            .expect("write ps1");
            (
                vec![
                    "powershell".into(),
                    "-NoProfile".into(),
                    "-ExecutionPolicy".into(),
                    "Bypass".into(),
                    "-File".into(),
                    script.to_string_lossy().to_string(),
                ],
                // Cold powershell.exe startup on GitHub windows-latest VMs exceeded 1800ms before
                // writing the PID file. 5s clears cold startup while staying far below the 30s ping.
                Duration::from_secs(5),
            )
        };
        #[cfg(not(windows))]
        let (command, timeout) = (
            vec![
                "sh".into(),
                "-c".into(),
                format!("sleep 10 & echo $! > '{pid_file_s}'"),
            ],
            Duration::from_millis(300),
        );

        let ext = ExternalExtractor::new(ExternalExtractorSpec {
            id: "hang-pipe".into(),
            version: "1".into(),
            domain: lawgiver_core::facts::RelationDomain::Code,
            language: "custom".into(),
            extensions: vec!["txt".into()],
            emits: Vec::new(),
            command,
            work_dir: None,
        })
        .expect("extractor");

        let started = Instant::now();
        let err = ext
            .extract_with_timeout(
                &ExtractInput {
                    rel_path: "a.txt",
                    abs_path: std::path::Path::new("a.txt"),
                    source: "hello",
                    content_hash: "deadbeef",
                },
                timeout,
                &mut FactSink::all(),
            )
            .expect_err("expected pipe-drain timeout");
        let elapsed = started.elapsed();
        assert!(
            err.to_string().contains("timed out"),
            "expected timeout error, got: {err}"
        );
        assert!(
            elapsed < timeout + Duration::from_secs(2),
            "pipe drain hung past deadline: elapsed={elapsed:?}"
        );

        #[cfg(windows)]
        {
            let pid_text = std::fs::read_to_string(&pid_file)
                .expect("descendant PID file should have been written before timeout");
            let pid: u32 = pid_text.trim().parse().expect("valid descendant PID");
            // Give the kernel a brief window to finalize process teardown after TerminateJobObject.
            let wait_start = Instant::now();
            while win_job::is_process_running(pid) && wait_start.elapsed() < Duration::from_secs(2)
            {
                thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !win_job::is_process_running(pid),
                "descendant PID {pid} survived timeout cleanup"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn job_object_assignment_fails_closed_on_invalid_handle() {
        let null_err = win_job::JobGuard::attach_raw(std::ptr::null_mut());
        assert!(null_err.is_err(), "null handle must fail containment");
        // Note: -1 is GetCurrentProcess() on Windows; use a bogus non-pseudo handle value.
        let bad_err = win_job::JobGuard::attach_raw(0x0000_DEADusize as *mut std::ffi::c_void);
        assert!(bad_err.is_err(), "invalid handle must fail containment");
    }
}
