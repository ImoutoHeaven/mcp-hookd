//! Atomic single-file persistence for webhook subscriptions and endpoint verification cache.

use crate::types::{CallbackErrorReason, SecretString, SubscriptionKey, random_base64url};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Notify, watch};
use zeroize::Zeroize;

pub const STATE_VERSION: u32 = 1;
const MAX_STATE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_GROUP_COMMIT_DEBOUNCE: Duration = Duration::from_millis(25);

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedSubscription {
    pub id: String,
    pub key: SubscriptionKey,
    pub arguments: Map<String, Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_ref: Option<String>,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    pub secret: SecretString,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_secret: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_secret_until: Option<u64>,
    pub refresh_before: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub safe_cursor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap_since_ms: Option<u64>,
    #[serde(default)]
    pub pending_truncated_for_refresh: bool,
    #[serde(default)]
    pub suspended: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<CallbackErrorReason>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VerifiedEndpoint {
    pub principal: String,
    pub url: String,
    pub secret_sha256: String,
    pub verified_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PersistedState {
    pub version: u32,
    #[serde(default)]
    pub subscriptions: Vec<PersistedSubscription>,
    #[serde(default)]
    pub verified_endpoints: Vec<VerifiedEndpoint>,
}

impl Default for PersistedState {
    fn default() -> Self {
        Self::empty()
    }
}

impl PersistedState {
    pub fn empty() -> Self {
        Self {
            version: STATE_VERSION,
            subscriptions: Vec::new(),
            verified_endpoints: Vec::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct StateStore {
    path: PathBuf,
    save_lock: Arc<Mutex<()>>,
}

impl StateStore {
    pub fn open(path: PathBuf) -> Result<(Self, PersistedState), String> {
        let base_name = base_file_name(&path)?.to_owned();
        let store = Self {
            path,
            save_lock: Arc::new(Mutex::new(())),
        };
        let parent = parent_dir(&store.path);
        match fs::symlink_metadata(parent) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "state directory {} must not be a symbolic link",
                        parent.display()
                    ));
                }
                ensure_state_dir(parent)?;
                cleanup_stale_temp_files(parent, &base_name);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!(
                    "cannot inspect state directory {}: {err}",
                    parent.display()
                ));
            }
        }
        match fs::symlink_metadata(&store.path) {
            Ok(meta) => {
                validate_existing_metadata(&store.path, &meta)?;
                let state = read_state_file(&store.path)?;
                Ok((store, state))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                let empty = PersistedState::empty();
                store.save(&empty)?;
                Ok((store, empty))
            }
            Err(err) => Err(format!(
                "cannot inspect state_path {}: {err}",
                store.path.display()
            )),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn save(&self, state: &PersistedState) -> Result<(), String> {
        let _guard = self
            .save_lock
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let parent = parent_dir(&self.path);
        create_state_dir(parent)?;
        validate_target_path(&self.path)?;

        let mut payload = serde_json::to_vec_pretty(state)
            .map_err(|e| format!("cannot serialize subscription state: {e}"))?;
        if payload.len() as u64 > MAX_STATE_FILE_BYTES {
            payload.zeroize();
            return Err(format!(
                "serialized subscription state exceeds maximum size limit ({MAX_STATE_FILE_BYTES} bytes)"
            ));
        }

        let base_name = base_file_name(&self.path)?;
        let suffix = random_base64url(12)?;
        let tmp_path = parent.join(format!(".{base_name}.tmp.{suffix}"));

        let write_res = write_temp_file(&tmp_path, &payload).and_then(|()| {
            validate_target_path(&self.path)?;
            replace_state_file(&tmp_path, &self.path).map_err(|e| {
                format!(
                    "cannot atomically replace state file {}: {e}",
                    self.path.display()
                )
            })
        });
        payload.zeroize();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        sync_directory(parent)?;
        Ok(())
    }
}

#[derive(Default)]
struct PendingBuffer {
    latest: Option<PersistedState>,
    target_gen: u64,
    flush_requested: bool,
    shutdown: bool,
}

#[derive(Clone, Debug, Default)]
struct FlushStatus {
    completed_gen: u64,
    last_error: Option<String>,
    closed: bool,
}

/// Async group-commit persister that coalesces dirty snapshots onto a single writer task.
#[derive(Clone)]
pub struct StoreHandle {
    store: StateStore,
    pending: Arc<Mutex<PendingBuffer>>,
    notify: Arc<Notify>,
    flush_notify: Arc<Notify>,
    status_rx: watch::Receiver<FlushStatus>,
    writer: Arc<tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,
}

impl StoreHandle {
    pub fn spawn(store: StateStore) -> Self {
        Self::spawn_with_debounce(store, DEFAULT_GROUP_COMMIT_DEBOUNCE)
    }

    pub fn spawn_with_debounce(store: StateStore, debounce: Duration) -> Self {
        let pending = Arc::new(Mutex::new(PendingBuffer::default()));
        let notify = Arc::new(Notify::new());
        let flush_notify = Arc::new(Notify::new());
        let (status_tx, status_rx) = watch::channel(FlushStatus::default());

        let worker_store = store.clone();
        let worker_pending = Arc::clone(&pending);
        let worker_notify = Arc::clone(&notify);
        let worker_flush_notify = Arc::clone(&flush_notify);

        let writer = tokio::spawn(async move {
            loop {
                let (has_work, immediate, shutdown) = {
                    let buf = worker_pending.lock().unwrap_or_else(|p| p.into_inner());
                    (
                        buf.latest.is_some(),
                        buf.flush_requested,
                        buf.shutdown || status_tx.is_closed(),
                    )
                };

                if !has_work {
                    if shutdown {
                        let mut st = status_tx.borrow().clone();
                        st.closed = true;
                        let _ = status_tx.send(st);
                        break;
                    }
                    tokio::select! {
                        () = worker_notify.notified() => {}
                        () = status_tx.closed() => {}
                    }
                    continue;
                }

                if !immediate && !shutdown && !debounce.is_zero() {
                    tokio::select! {
                        () = tokio::time::sleep(debounce) => {}
                        () = worker_flush_notify.notified() => {}
                        () = status_tx.closed() => {}
                    }
                }

                let (snapshot, generation) = {
                    let mut buf = worker_pending.lock().unwrap_or_else(|p| p.into_inner());
                    buf.flush_requested = false;
                    (buf.latest.take(), buf.target_gen)
                };

                let Some(state) = snapshot else {
                    continue;
                };

                let save_store = worker_store.clone();
                let save_result = tokio::task::spawn_blocking(move || save_store.save(&state))
                    .await
                    .unwrap_or_else(|e| Err(format!("state writer task failed: {e}")));

                let next_status = FlushStatus {
                    completed_gen: generation,
                    last_error: save_result.err(),
                    closed: false,
                };
                let _ = status_tx.send(next_status);
            }
        });

        Self {
            store,
            pending,
            notify,
            flush_notify,
            status_rx,
            writer: Arc::new(tokio::sync::Mutex::new(Some(writer))),
        }
    }

    pub fn path(&self) -> &Path {
        self.store.path()
    }

    #[cfg(test)]
    pub(crate) fn save_lock(&self) -> Arc<Mutex<()>> {
        Arc::clone(&self.store.save_lock)
    }

    #[cfg(test)]
    pub(crate) async fn hold_writer_join(
        &self,
    ) -> tokio::sync::MutexGuard<'_, Option<tokio::task::JoinHandle<()>>> {
        self.writer.lock().await
    }

    /// Queue a state snapshot for group-commit persistence.
    pub fn mark_dirty(&self, state: PersistedState) {
        {
            let mut buf = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            buf.target_gen = buf.target_gen.saturating_add(1);
            buf.latest = Some(state);
        }
        self.notify.notify_one();
    }

    /// Wait until all snapshots queued before this call are persisted to disk.
    pub async fn flush(&self) -> Result<(), String> {
        let target = {
            let mut buf = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            buf.flush_requested = true;
            buf.target_gen
        };
        self.notify.notify_one();
        self.flush_notify.notify_one();

        let mut rx = self.status_rx.clone();
        loop {
            {
                let status = rx.borrow();
                if status.completed_gen >= target {
                    return match &status.last_error {
                        Some(err) => Err(err.clone()),
                        None => Ok(()),
                    };
                }
                if status.closed {
                    return Err("state writer task stopped before flush completed".into());
                }
            }
            if rx.changed().await.is_err() {
                return Err("state writer task terminated unexpectedly".into());
            }
        }
    }

    /// Queue a snapshot and wait for it to reach disk.
    pub async fn save_and_flush(&self, state: PersistedState) -> Result<(), String> {
        self.mark_dirty(state);
        self.flush().await
    }

    /// Flush pending writes and stop the background writer task.
    pub async fn shutdown(&self) -> Result<(), String> {
        let res = self.flush().await;
        {
            let mut buf = self.pending.lock().unwrap_or_else(|p| p.into_inner());
            buf.shutdown = true;
        }
        self.notify.notify_one();
        self.flush_notify.notify_one();
        let mut writer = self.writer.lock().await;
        let joined = match writer.as_mut() {
            Some(task) => task
                .await
                .map_err(|error| format!("state writer task failed: {error}")),
            None => Ok(()),
        };
        writer.take();
        res.and(joined)
    }
}

fn base_file_name(path: &Path) -> Result<&str, String> {
    path.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("state_path {} has invalid file name", path.display()))
}

fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

#[cfg(any(windows, test))]
fn build_owner_only_sddl(user_sid: &str, inherit: bool, elevated: bool) -> String {
    let flags = if inherit { "OICI" } else { "" };
    let mut sddl = format!("D:P(A;{flags};GA;;;{user_sid})");
    if !user_sid.eq_ignore_ascii_case("S-1-5-18") {
        sddl.push_str(&format!("(A;{flags};GA;;;SY)"));
    }
    if !user_sid.eq_ignore_ascii_case("S-1-5-32-544") {
        sddl.push_str(&format!("(A;{flags};GA;;;BA)"));
    }
    if elevated {
        sddl.push_str(&format!("S:(ML;{flags};NWNR;;;HI)"));
    }
    sddl
}

fn ensure_state_dir(parent: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|e| format!("cannot open state directory {}: {e}", parent.display()))?;
        let meta = dir_file
            .metadata()
            .map_err(|e| format!("cannot stat state directory {}: {e}", parent.display()))?;
        let expected_uid = unsafe { libc::geteuid() };
        if meta.uid() != expected_uid {
            return Err(format!(
                "state directory {} is owned by uid {}, expected {}",
                parent.display(),
                meta.uid(),
                expected_uid
            ));
        }
        let mode = meta.permissions().mode();
        if mode & 0o1022 != 0 {
            return Err(format!(
                "state directory {} must not be sticky or writable by group or others; use a dedicated state directory",
                parent.display()
            ));
        }
        if mode & 0o777 != 0o700 {
            dir_file
                .set_permissions(fs::Permissions::from_mode(0o700))
                .map_err(|e| {
                    format!(
                        "cannot enforce 0700 on state directory {}: {e}",
                        parent.display()
                    )
                })?;
        }
    }
    #[cfg(windows)]
    {
        windows_platform::verify_and_enforce_state_dir_security(parent)?;
    }
    Ok(())
}

fn create_state_dir(parent: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        builder.mode(0o700);
        builder
            .create(parent)
            .map_err(|e| format!("cannot create state directory {}: {e}", parent.display()))?;
        ensure_state_dir(parent)?;
    }
    #[cfg(windows)]
    {
        windows_platform::create_and_verify_state_dir(parent)?;
    }
    Ok(())
}

fn cleanup_stale_temp_files(parent: &Path, base_name: &str) {
    let prefix = format!(".{base_name}.tmp.");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name.to_str().is_some_and(|s| s.starts_with(&prefix))
            && entry
                .file_type()
                .is_ok_and(|ft| ft.is_file() && !ft.is_symlink())
        {
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn replace_state_file(tmp_path: &Path, target: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::rename(tmp_path, target)
    }
    #[cfg(windows)]
    {
        windows_platform::replace_file_with_retry(tmp_path, target)
    }
}

fn validate_target_path(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            validate_existing_metadata(path, &meta)?;
            #[cfg(windows)]
            windows_platform::verify_existing_state_file(path)?;
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!(
            "cannot inspect state_path {}: {err}",
            path.display()
        )),
    }
}

fn validate_existing_metadata(path: &Path, meta: &fs::Metadata) -> Result<(), String> {
    let ft = meta.file_type();
    if ft.is_symlink() {
        return Err(format!(
            "state_path {} must not be a symbolic link",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x400) != 0 {
            return Err(format!(
                "state_path {} must not be a reparse point",
                path.display()
            ));
        }
    }
    if ft.is_dir() || !ft.is_file() {
        return Err(format!(
            "state_path {} must be a regular file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let expected_uid = unsafe { libc::geteuid() };
        if meta.uid() != expected_uid {
            return Err(format!(
                "state file {} is owned by uid {}, expected {}",
                path.display(),
                meta.uid(),
                expected_uid
            ));
        }
        if meta.nlink() > 1 {
            return Err(format!(
                "state_path {} must not have multiple hard links",
                path.display()
            ));
        }
    }
    Ok(())
}

fn read_state_file(path: &Path) -> Result<PersistedState, String> {
    let file = open_state_for_read(path)?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat open state file {}: {e}", path.display()))?;
    validate_existing_metadata(path, &meta)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if (meta.permissions().mode() & 0o777) != 0o600 {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!("cannot enforce 0600 on state file {}: {e}", path.display())
                })?;
        }
    }
    #[cfg(windows)]
    {
        windows_platform::verify_and_enforce_state_file_security(&file, path)?;
    }
    if meta.len() > MAX_STATE_FILE_BYTES {
        return Err(format!(
            "state file {} exceeds maximum size limit",
            path.display()
        ));
    }
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_STATE_FILE_BYTES as usize));
    file.take(MAX_STATE_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read state file {}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_STATE_FILE_BYTES {
        buf.zeroize();
        return Err(format!(
            "state file {} exceeds maximum size limit",
            path.display()
        ));
    }
    let parsed: Result<PersistedState, _> = serde_json::from_slice(&buf);
    buf.zeroize();
    let parsed = parsed.map_err(|e| format!("invalid state JSON in {}: {e}", path.display()))?;
    if parsed.version != STATE_VERSION {
        return Err(format!(
            "unsupported state version {} in {}",
            parsed.version,
            path.display()
        ));
    }
    Ok(parsed)
}

fn open_state_for_read(path: &Path) -> Result<fs::File, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT);
    }
    opts.open(path)
        .map_err(|e| format!("cannot open state file {}: {e}", path.display()))
}

fn write_temp_file(tmp_path: &Path, payload: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(tmp_path)
            .map_err(|e| {
                format!(
                    "cannot create temporary state file {}: {e}",
                    tmp_path.display()
                )
            })?
    };

    #[cfg(windows)]
    let mut file = windows_platform::create_private_temp_file(tmp_path).map_err(|e| {
        format!(
            "cannot create temporary state file {}: {e}",
            tmp_path.display()
        )
    })?;

    file.write_all(payload).map_err(|e| {
        format!(
            "cannot write temporary state file {}: {e}",
            tmp_path.display()
        )
    })?;
    file.sync_all().map_err(|e| {
        format!(
            "cannot sync temporary state file {}: {e}",
            tmp_path.display()
        )
    })?;
    Ok(())
}

fn sync_directory(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(dir)
            .map_err(|e| format!("cannot open state directory {}: {e}", dir.display()))?;
        dir_file
            .sync_all()
            .map_err(|e| format!("cannot sync state directory {}: {e}", dir.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

#[cfg(windows)]
mod windows_platform {
    use super::build_owner_only_sddl;
    use std::ffi::{OsStr, c_void};
    use std::fs::{self, File};
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{
        ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_SHARING_VIOLATION, GENERIC_READ,
        GENERIC_WRITE, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT, SetSecurityInfo,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation,
        GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetTokenInformation,
        INHERIT_ONLY_ACE, IsValidSid, IsWellKnownSid, LABEL_SECURITY_INFORMATION,
        NO_PROPAGATE_INHERIT_ACE, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
        SECURITY_ATTRIBUTES, SYSTEM_MANDATORY_LABEL_ACE, TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
        TokenElevation, TokenUser, WinBuiltinAdministratorsSid, WinLocalSystemSid,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CREATE_NEW, CreateDirectoryW, CreateFileW,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
        FILE_SHARE_WRITE, GetFileInformationByHandle, MOVEFILE_REPLACE_EXISTING,
        MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
    };
    use windows_sys::Win32::System::SystemServices::{
        SECURITY_MANDATORY_HIGH_RID, SYSTEM_MANDATORY_LABEL_ACE_TYPE,
        SYSTEM_MANDATORY_LABEL_NO_READ_UP, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const ACCESS_ALLOWED_ACE_KIND: u8 = 0;
    const CONTAINER_AND_OBJECT_INHERIT_FLAGS: u8 = 0x03;
    const SID_HEADER_BYTES: usize = 8;
    const SID_MAX_SUB_AUTHORITIES: usize = 15;

    struct LocalFreeGuard(*mut u16);

    impl Drop for LocalFreeGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }

    pub(super) struct OwnedDescriptor(pub(super) PSECURITY_DESCRIPTOR);

    impl Drop for OwnedDescriptor {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { LocalFree(self.0 as HLOCAL) };
            }
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum HandleSecurityState {
        StrictProtected,
        NeedsDaclTightening,
        MissingHighIntegrityLabel,
        UntrustedOwner,
    }

    fn open_current_process_token() -> io::Result<OwnedHandle> {
        let mut raw_token: HANDLE = std::ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { OwnedHandle::from_raw_handle(raw_token) })
    }

    pub(super) fn is_elevated() -> io::Result<bool> {
        let token = open_current_process_token()?;
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut needed = 0u32;
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut needed,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(elevation.TokenIsElevated != 0)
    }

    fn sid_text(sid: PSID) -> io::Result<String> {
        let mut text: *mut u16 = std::ptr::null_mut();
        if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _guard = LocalFreeGuard(text);
        let mut len = 0usize;
        unsafe {
            while *text.add(len) != 0 {
                len += 1;
            }
        }
        Ok(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(text, len)
        }))
    }

    struct ProcessUserSid {
        buffer: Vec<usize>,
        sddl_sid: String,
    }

    impl ProcessUserSid {
        fn current() -> io::Result<Self> {
            let token = open_current_process_token()?;
            Self::from_token(token.as_raw_handle())
        }

        fn from_token(token: HANDLE) -> io::Result<Self> {
            let mut needed = 0u32;
            unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed) };
            if needed == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut buffer = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
            let length = (buffer.len() * std::mem::size_of::<usize>()) as u32;
            if unsafe {
                GetTokenInformation(
                    token,
                    TokenUser,
                    buffer.as_mut_ptr().cast(),
                    length,
                    &mut needed,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
            if user.User.Sid.is_null() || unsafe { IsValidSid(user.User.Sid) } == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "process token returned invalid user SID",
                ));
            }
            let sddl_sid = sid_text(user.User.Sid)?;
            Ok(Self { buffer, sddl_sid })
        }

        fn psid(&self) -> PSID {
            let user = unsafe { &*self.buffer.as_ptr().cast::<TOKEN_USER>() };
            user.User.Sid
        }
    }

    fn wide(s: &OsStr) -> io::Result<Vec<u16>> {
        let mut out: Vec<u16> = s.encode_wide().collect();
        if out.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path contains NUL",
            ));
        }
        out.push(0);
        Ok(out)
    }

    pub(super) fn descriptor_from_sddl(sddl: &str) -> io::Result<OwnedDescriptor> {
        let w = wide(OsStr::new(sddl))?;
        let mut desc: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                w.as_ptr(),
                SDDL_REVISION_1,
                &mut desc,
                std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(OwnedDescriptor(desc))
    }

    fn owner_only_descriptor(
        user_sid: &str,
        inherit: bool,
        elevated: bool,
    ) -> io::Result<OwnedDescriptor> {
        let sddl = build_owner_only_sddl(user_sid, inherit, elevated);
        descriptor_from_sddl(&sddl)
    }

    fn extract_dacl(desc: &OwnedDescriptor) -> io::Result<*mut ACL> {
        let mut present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorDacl(desc.0, &mut present, &mut dacl, &mut defaulted) }
            == 0
            || present == 0
            || dacl.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        Ok(dacl)
    }

    fn collect_missing_ancestors(parent: &Path) -> Vec<PathBuf> {
        let mut missing = Vec::new();
        for ancestor in parent.ancestors() {
            if ancestor.as_os_str().is_empty() || fs::symlink_metadata(ancestor).is_ok() {
                break;
            }
            missing.push(ancestor.to_path_buf());
        }
        missing
    }

    pub(super) fn create_dir_with_descriptor(dir: &Path, desc: &OwnedDescriptor) -> io::Result<()> {
        let wdir = wide(dir.as_os_str())?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: desc.0,
            bInheritHandle: 0,
        };
        if unsafe { CreateDirectoryW(wdir.as_ptr(), &sa) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(err);
            }
        }
        Ok(())
    }

    pub fn create_and_verify_state_dir(parent: &Path) -> Result<(), String> {
        let missing_dirs = collect_missing_ancestors(parent);
        if !missing_dirs.is_empty() {
            let user = ProcessUserSid::current().map_err(|e| {
                format!(
                    "cannot query process user SID for state directory {}: {e}",
                    parent.display()
                )
            })?;
            let elevated = is_elevated().map_err(|e| {
                format!(
                    "cannot query process elevation for state directory {}: {e}",
                    parent.display()
                )
            })?;
            let desc = owner_only_descriptor(&user.sddl_sid, true, elevated).map_err(|e| {
                format!(
                    "cannot build security descriptor for state directory {}: {e}",
                    parent.display()
                )
            })?;
            for dir in missing_dirs.iter().rev() {
                create_dir_with_descriptor(dir, &desc)
                    .map_err(|e| format!("cannot create state directory {}: {e}", dir.display()))?;
            }
        }
        verify_and_enforce_state_dir_security(parent)
    }

    fn query_handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(info)
    }

    fn validate_file_handle_info(
        path: &Path,
        info: &BY_HANDLE_FILE_INFORMATION,
    ) -> Result<(), String> {
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "state_path {} must not be a reparse point",
                path.display()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
            return Err(format!(
                "state_path {} must be a regular file",
                path.display()
            ));
        }
        if info.nNumberOfLinks != 1 {
            return Err(format!(
                "state_path {} must not have multiple hard links",
                path.display()
            ));
        }
        Ok(())
    }

    fn validate_dir_handle_info(
        dir: &Path,
        info: &BY_HANDLE_FILE_INFORMATION,
    ) -> Result<(), String> {
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(format!(
                "state directory {} must not be a reparse point",
                dir.display()
            ));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0 {
            return Err(format!(
                "state directory {} must be a directory",
                dir.display()
            ));
        }
        Ok(())
    }

    pub fn verify_existing_state_file(path: &Path) -> Result<(), String> {
        let wpath = wide(path.as_os_str())
            .map_err(|e| format!("cannot inspect state_path {}: {e}", path.display()))?;
        let handle = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(());
            }
            return Err(format!(
                "cannot inspect state_path {}: {err}",
                path.display()
            ));
        }
        let file = unsafe { File::from_raw_handle(handle) };
        verify_and_enforce_state_file_security(&file, path)
    }

    fn is_trusted_sid(candidate: PSID, current_user_sid: PSID) -> bool {
        if candidate.is_null() || unsafe { IsValidSid(candidate) } == 0 {
            return false;
        }
        unsafe {
            EqualSid(candidate, current_user_sid) != 0
                || IsWellKnownSid(candidate, WinLocalSystemSid) != 0
                || IsWellKnownSid(candidate, WinBuiltinAdministratorsSid) != 0
        }
    }

    pub(super) fn is_strict_protected_dacl(
        sd: PSECURITY_DESCRIPTOR,
        dacl: *const ACL,
        current_user_sid: PSID,
        require_inheritable: bool,
    ) -> io::Result<bool> {
        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if (control & SE_DACL_PROTECTED) == 0 || dacl.is_null() {
            return Ok(false);
        }
        let mut acl_size = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_size as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if acl_size.AceCount == 0 {
            return Ok(false);
        }
        let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
        let mut has_inheritable_ace = false;
        for ace_index in 0..acl_size.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, ace_index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if header.AceType != ACCESS_ALLOWED_ACE_KIND
                || (header.AceSize as usize) < sid_offset + SID_HEADER_BYTES
            {
                return Ok(false);
            }
            if (header.AceFlags & CONTAINER_AND_OBJECT_INHERIT_FLAGS)
                == CONTAINER_AND_OBJECT_INHERIT_FLAGS
            {
                has_inheritable_ace = true;
            }
            let allow_ace = unsafe { &*(ace_ptr as *const ACCESS_ALLOWED_ACE) };
            let trustee_sid = std::ptr::addr_of!(allow_ace.SidStart) as PSID;
            let sub_auth_count = unsafe { *((trustee_sid as *const u8).add(1)) } as usize;
            let expected_sid_bytes = SID_HEADER_BYTES + 4 * sub_auth_count;
            if sub_auth_count > SID_MAX_SUB_AUTHORITIES
                || (header.AceSize as usize) < sid_offset + expected_sid_bytes
            {
                return Ok(false);
            }
            if !is_trusted_sid(trustee_sid, current_user_sid) {
                return Ok(false);
            }
        }
        Ok(!require_inheritable || has_inheritable_ace)
    }

    fn has_valid_high_mandatory_label(sacl: *const ACL, is_dir: bool) -> io::Result<bool> {
        if sacl.is_null() {
            return Ok(false);
        }
        let mut acl_size = ACL_SIZE_INFORMATION {
            AceCount: 0,
            AclBytesInUse: 0,
            AclBytesFree: 0,
        };
        if unsafe {
            GetAclInformation(
                sacl,
                (&mut acl_size as *mut ACL_SIZE_INFORMATION).cast(),
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let sid_offset = std::mem::offset_of!(SYSTEM_MANDATORY_LABEL_ACE, SidStart);
        let required_mask = SYSTEM_MANDATORY_LABEL_NO_READ_UP | SYSTEM_MANDATORY_LABEL_NO_WRITE_UP;
        let dir_inherit = (CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE) as u8;
        let dir_forbidden = (INHERIT_ONLY_ACE | NO_PROPAGATE_INHERIT_ACE) as u8;
        let mut found_valid = false;
        for ace_index in 0..acl_size.AceCount {
            let mut ace_ptr: *mut c_void = std::ptr::null_mut();
            if unsafe { GetAce(sacl, ace_index, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
                return Err(io::Error::last_os_error());
            }
            let header = unsafe { &*(ace_ptr as *const ACE_HEADER) };
            if header.AceType != SYSTEM_MANDATORY_LABEL_ACE_TYPE as u8 {
                continue;
            }
            if found_valid || (header.AceSize as usize) < sid_offset + SID_HEADER_BYTES {
                return Ok(false);
            }
            let label = unsafe { &*(ace_ptr as *const SYSTEM_MANDATORY_LABEL_ACE) };
            let sid = std::ptr::addr_of!(label.SidStart) as PSID;
            let sub_auth_count = unsafe { *((sid as *const u8).add(1)) } as usize;
            let expected_sid_bytes = SID_HEADER_BYTES + 4 * sub_auth_count;
            if sub_auth_count > SID_MAX_SUB_AUTHORITIES
                || (header.AceSize as usize) < sid_offset + expected_sid_bytes
            {
                return Ok(false);
            }
            let sid_str = sid_text(sid)?;
            let high_enough = sid_str
                .strip_prefix("S-1-16-")
                .and_then(|v| v.parse::<u32>().ok())
                .is_some_and(|rid| rid >= SECURITY_MANDATORY_HIGH_RID as u32);
            let flags_ok = if is_dir {
                (header.AceFlags & dir_inherit) == dir_inherit
                    && (header.AceFlags & dir_forbidden) == 0
            } else {
                (header.AceFlags & INHERIT_ONLY_ACE as u8) == 0
            };
            if !high_enough || !flags_ok || (label.Mask & required_mask) != required_mask {
                return Ok(false);
            }
            found_valid = true;
        }
        Ok(found_valid)
    }

    fn inspect_handle_security(
        handle: HANDLE,
        current_user_sid: PSID,
        is_dir: bool,
        elevated: bool,
    ) -> io::Result<HandleSecurityState> {
        let mut owner_sid: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sacl: *mut ACL = std::ptr::null_mut();
        let mut raw_sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let info_flags = OWNER_SECURITY_INFORMATION
            | DACL_SECURITY_INFORMATION
            | if elevated {
                LABEL_SECURITY_INFORMATION
            } else {
                0
            };
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                info_flags,
                &mut owner_sid,
                std::ptr::null_mut(),
                &mut dacl,
                if elevated {
                    &mut sacl
                } else {
                    std::ptr::null_mut()
                },
                &mut raw_sd,
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let sd = OwnedDescriptor(raw_sd);
        if !is_trusted_sid(owner_sid, current_user_sid) {
            return Ok(HandleSecurityState::UntrustedOwner);
        }
        if elevated && !has_valid_high_mandatory_label(sacl, is_dir)? {
            return Ok(HandleSecurityState::MissingHighIntegrityLabel);
        }
        if is_strict_protected_dacl(sd.0, dacl, current_user_sid, is_dir)? {
            Ok(HandleSecurityState::StrictProtected)
        } else {
            Ok(HandleSecurityState::NeedsDaclTightening)
        }
    }

    fn same_file_identity(a: &BY_HANDLE_FILE_INFORMATION, b: &BY_HANDLE_FILE_INFORMATION) -> bool {
        a.dwVolumeSerialNumber == b.dwVolumeSerialNumber
            && a.nFileIndexHigh == b.nFileIndexHigh
            && a.nFileIndexLow == b.nFileIndexLow
    }

    fn tighten_dacl_for_same_object(
        path: &Path,
        expected: &BY_HANDLE_FILE_INFORMATION,
        user_sid_sddl: &str,
        is_dir: bool,
    ) -> io::Result<()> {
        let desc = owner_only_descriptor(user_sid_sddl, is_dir, false)?;
        let dacl = extract_dacl(&desc)?;
        let wpath = wide(path.as_os_str())?;
        let flags = if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT
        } else {
            FILE_FLAG_OPEN_REPARSE_POINT
        };
        let handle = unsafe {
            CreateFileW(
                wpath.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL | WRITE_DAC,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let dac_file = unsafe { File::from_raw_handle(handle) };
        let actual = query_handle_info(&dac_file)?;
        let valid_kind = if is_dir {
            (actual.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0
                && (actual.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0
        } else {
            (actual.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))
                == 0
                && actual.nNumberOfLinks == 1
        };
        if !same_file_identity(expected, &actual) || !valid_kind {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "filesystem target changed during DACL enforcement",
            ));
        }
        let status = unsafe {
            SetSecurityInfo(
                dac_file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                dacl,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        Ok(())
    }

    pub fn verify_and_enforce_state_dir_security(dir: &Path) -> Result<(), String> {
        let wdir = wide(dir.as_os_str())
            .map_err(|e| format!("cannot inspect state directory {}: {e}", dir.display()))?;
        let handle = unsafe {
            CreateFileW(
                wdir.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(format!(
                "cannot open state directory {}: {}",
                dir.display(),
                io::Error::last_os_error()
            ));
        }
        let dir_file = unsafe { File::from_raw_handle(handle) };
        let info = query_handle_info(&dir_file)
            .map_err(|e| format!("cannot inspect state directory {}: {e}", dir.display()))?;
        validate_dir_handle_info(dir, &info)?;

        verify_and_enforce_handle_security(&dir_file, dir, &info, true)
    }

    pub fn verify_and_enforce_state_file_security(file: &File, path: &Path) -> Result<(), String> {
        let info = query_handle_info(file)
            .map_err(|e| format!("cannot inspect open state file {}: {e}", path.display()))?;
        validate_file_handle_info(path, &info)?;
        verify_and_enforce_handle_security(file, path, &info, false)
    }

    fn verify_and_enforce_handle_security(
        file: &File,
        path: &Path,
        info: &BY_HANDLE_FILE_INFORMATION,
        is_dir: bool,
    ) -> Result<(), String> {
        let kind = if is_dir { "directory" } else { "file" };
        let user = ProcessUserSid::current().map_err(|e| {
            format!(
                "cannot query process user SID for state {kind} {}: {e}",
                path.display()
            )
        })?;
        let elevated = is_elevated().map_err(|e| {
            format!(
                "cannot query process elevation for state {kind} {}: {e}",
                path.display()
            )
        })?;
        let inspect = || {
            inspect_handle_security(file.as_raw_handle(), user.psid(), is_dir, elevated).map_err(
                |e| {
                    format!(
                        "cannot inspect security descriptor on {}: {e}",
                        path.display()
                    )
                },
            )
        };
        match inspect()? {
            HandleSecurityState::StrictProtected => Ok(()),
            HandleSecurityState::UntrustedOwner => Err(format!(
                "state {kind} {} is owned by an untrusted principal",
                path.display()
            )),
            HandleSecurityState::MissingHighIntegrityLabel => Err(format!(
                "state {kind} {} lacks a High Mandatory Integrity Label required for elevated execution",
                path.display()
            )),
            HandleSecurityState::NeedsDaclTightening => {
                tighten_dacl_for_same_object(path, info, &user.sddl_sid, is_dir).map_err(|e| {
                    format!(
                        "cannot enforce protected DACL on state {kind} {}: {e}",
                        path.display()
                    )
                })?;
                if inspect()? != HandleSecurityState::StrictProtected {
                    return Err(format!(
                        "state {kind} {} failed protected DACL verification after tightening",
                        path.display()
                    ));
                }
                Ok(())
            }
        }
    }

    pub fn create_private_temp_file(path: &Path) -> io::Result<File> {
        let user = ProcessUserSid::current()?;
        let elevated = is_elevated()?;
        let desc = owner_only_descriptor(&user.sddl_sid, false, elevated)?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: desc.0,
            bInheritHandle: 0,
        };
        let name = wide(path.as_os_str())?;
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                &sa,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_handle(handle) };
        let info = query_handle_info(&file)?;
        if (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "temporary state file is not a regular file",
            ));
        }
        if info.nNumberOfLinks != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "temporary state file must not have multiple hard links",
            ));
        }
        Ok(file)
    }

    pub fn replace_file_with_retry(from: &Path, to: &Path) -> io::Result<()> {
        let from_w = wide(from.as_os_str())?;
        let to_w = wide(to.as_os_str())?;
        const MAX_RETRIES: usize = 5;
        for attempt in 0..=MAX_RETRIES {
            let ok = unsafe {
                MoveFileExW(
                    from_w.as_ptr(),
                    to_w.as_ptr(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
                )
            };
            if ok != 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if attempt < MAX_RETRIES
                && matches!(
                    err.raw_os_error(),
                    Some(code)
                        if code == ERROR_ACCESS_DENIED as i32
                            || code == ERROR_SHARING_VIOLATION as i32
                )
            {
                std::thread::sleep(Duration::from_millis(10u64 << attempt));
                continue;
            }
            return Err(err);
        }
        unreachable!()
    }

    #[cfg(test)]
    pub(super) fn sddl_satisfies_strict_dacl(
        sddl: &str,
        require_inheritable: bool,
    ) -> io::Result<bool> {
        let user = ProcessUserSid::current()?;
        let desc = descriptor_from_sddl(sddl)?;
        let mut present = 0;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut defaulted = 0;
        if unsafe { GetSecurityDescriptorDacl(desc.0, &mut present, &mut dacl, &mut defaulted) }
            == 0
        {
            return Err(io::Error::last_os_error());
        }
        let dacl_ptr = if present == 0 {
            std::ptr::null()
        } else {
            dacl.cast_const()
        };
        is_strict_protected_dacl(desc.0, dacl_ptr, user.psid(), require_inheritable)
    }

    #[cfg(test)]
    pub(super) fn current_sddl_sid() -> io::Result<String> {
        Ok(ProcessUserSid::current()?.sddl_sid)
    }

    #[cfg(test)]
    pub(super) fn is_dir_already_strict_protected(dir: &Path) -> io::Result<bool> {
        let wdir = wide(dir.as_os_str())?;
        let handle = unsafe {
            CreateFileW(
                wdir.as_ptr(),
                FILE_READ_ATTRIBUTES | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let dir_file = unsafe { File::from_raw_handle(handle) };
        let user = ProcessUserSid::current()?;
        let elevated = is_elevated()?;
        Ok(
            inspect_handle_security(dir_file.as_raw_handle(), user.psid(), true, elevated)?
                == HandleSecurityState::StrictProtected,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Map, Value};

    fn sample_subscription(id_suffix: &str, refresh_before: u64) -> PersistedSubscription {
        let mut args = Map::new();
        args.insert("repo".into(), Value::String("demo".into()));
        let key = SubscriptionKey::new(
            "aref_user1",
            format!("https://hooks.example.com/{id_suffix}"),
            "ci.build_failed",
            &args,
        )
        .unwrap();
        PersistedSubscription {
            id: key.subscription_id(),
            key,
            arguments: args,
            auth_ref: Some("aref_user1".into()),
            granted_scopes: vec!["events:read".into()],
            secret: SecretString::new("whsec_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="),
            prev_secret: Some(SecretString::new(
                "whsec_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=",
            )),
            prev_secret_until: Some(refresh_before + 300),
            refresh_before,
            safe_cursor: Some("cur_42".into()),
            bootstrap_since_ms: None,
            pending_truncated_for_refresh: true,
            suspended: false,
            last_error: Some(CallbackErrorReason::Timeout),
        }
    }

    #[test]
    fn roundtrip_and_deny_unknown_fields() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("nested/subscriptions.json");
        let (store, initial) = StateStore::open(path.clone()).unwrap();
        assert_eq!(initial, PersistedState::empty());

        let state = PersistedState {
            version: STATE_VERSION,
            subscriptions: vec![sample_subscription("a", 1_800_000_000)],
            verified_endpoints: vec![VerifiedEndpoint {
                principal: "aref_user1".into(),
                url: "https://hooks.example.com/a".into(),
                secret_sha256: "deadbeef".into(),
                verified_at: 1_799_999_000,
            }],
        };
        store.save(&state).unwrap();

        let (_, reloaded) = StateStore::open(path.clone()).unwrap();
        assert_eq!(reloaded, state);

        // Unknown fields must be rejected.
        let bad_json = r#"{"version":1,"subscriptions":[],"verified_endpoints":[],"extra":true}"#;
        fs::write(&path, bad_json).unwrap();
        assert!(StateStore::open(path.clone()).is_err());

        // Unsupported version must be rejected.
        let bad_ver = r#"{"version":2,"subscriptions":[],"verified_endpoints":[]}"#;
        fs::write(&path, bad_ver).unwrap();
        assert!(StateStore::open(path).is_err());
    }

    #[test]
    fn cleans_stale_temp_files_and_enforces_unix_permissions() {
        let dir = tempfile::TempDir::new().unwrap();
        let nested = dir.path().join("priv/subscriptions.json");
        let (_store, _) = StateStore::open(nested.clone()).unwrap();

        let parent = nested.parent().unwrap();
        let stale_tmp = parent.join(".subscriptions.json.tmp.leftover");
        fs::write(&stale_tmp, b"partial").unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(parent).unwrap().permissions().mode() & 0o777,
                0o700
            );
            fs::set_permissions(&nested, fs::Permissions::from_mode(0o644)).unwrap();
        }

        let (_store, _) = StateStore::open(nested.clone()).unwrap();
        assert!(!stale_tmp.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&nested).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn owner_only_sddl_covers_elevation_and_well_known_sids() {
        let sid = "S-1-5-21-100-200-300-1001";
        assert_eq!(
            build_owner_only_sddl(sid, false, false),
            "D:P(A;;GA;;;S-1-5-21-100-200-300-1001)(A;;GA;;;SY)(A;;GA;;;BA)"
        );
        assert_eq!(
            build_owner_only_sddl(sid, true, false),
            "D:P(A;OICI;GA;;;S-1-5-21-100-200-300-1001)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)"
        );
        assert_eq!(
            build_owner_only_sddl(sid, false, true),
            "D:P(A;;GA;;;S-1-5-21-100-200-300-1001)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNR;;;HI)"
        );
        assert_eq!(
            build_owner_only_sddl(sid, true, true),
            "D:P(A;OICI;GA;;;S-1-5-21-100-200-300-1001)(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)S:(ML;OICI;NWNR;;;HI)"
        );
        assert_eq!(
            build_owner_only_sddl("S-1-5-18", false, false),
            "D:P(A;;GA;;;S-1-5-18)(A;;GA;;;BA)"
        );
        assert_eq!(
            build_owner_only_sddl("S-1-5-32-544", true, true),
            "D:P(A;OICI;GA;;;S-1-5-32-544)(A;OICI;GA;;;SY)S:(ML;OICI;NWNR;;;HI)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        fs::create_dir(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let real_file = state_dir.join("real.json");
        fs::write(
            &real_file,
            r#"{"version":1,"subscriptions":[],"verified_endpoints":[]}"#,
        )
        .unwrap();

        // Symlink target must be rejected on open.
        let link_path = state_dir.join("link.json");
        symlink(&real_file, &link_path).unwrap();
        let err = StateStore::open(link_path).unwrap_err();
        assert!(err.contains("symbolic link"), "unexpected error: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn rejects_multiple_hard_links() {
        let dir = tempfile::TempDir::new().unwrap();
        let state_dir = dir.path().join("state");
        let hard_a = state_dir.join("hard_a.json");
        let hard_b = state_dir.join("hard_b.json");
        let (store, _) = StateStore::open(hard_a.clone()).unwrap();
        fs::hard_link(&hard_a, &hard_b).unwrap();

        let err_open = StateStore::open(hard_a.clone()).unwrap_err();
        assert!(
            err_open.contains("hard links"),
            "unexpected error: {err_open}"
        );

        let err_save = store.save(&PersistedState::empty()).unwrap_err();
        assert!(
            err_save.contains("hard links"),
            "unexpected error: {err_save}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_tightens_permissive_parent_and_rejects_symlinked_parent_before_cleanup() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let dir = tempfile::TempDir::new().unwrap();
        let precreated = dir.path().join("precreated");
        fs::create_dir(&precreated).unwrap();
        fs::set_permissions(&precreated, fs::Permissions::from_mode(0o755)).unwrap();
        let state_file = precreated.join("subscriptions.json");
        fs::write(
            &state_file,
            r#"{"version":1,"subscriptions":[],"verified_endpoints":[]}"#,
        )
        .unwrap();

        // Pre-existing 0755 parent must be tightened to 0700 on open even without a save.
        let (_store, _) = StateStore::open(state_file).unwrap();
        assert_eq!(
            fs::metadata(&precreated).unwrap().permissions().mode() & 0o777,
            0o700
        );

        // Symlinked parent must be rejected on open BEFORE temp-file cleanup runs.
        let target_dir = dir.path().join("real_target");
        fs::create_dir(&target_dir).unwrap();
        let sentinel_tmp = target_dir.join(".subscriptions.json.tmp.keep");
        fs::write(&sentinel_tmp, b"keep").unwrap();
        let sym_parent = dir.path().join("sym_parent");
        symlink(&target_dir, &sym_parent).unwrap();
        let err = StateStore::open(sym_parent.join("subscriptions.json")).unwrap_err();
        assert!(err.contains("symbolic link"), "unexpected error: {err}");
        assert!(
            sentinel_tmp.exists(),
            "temp cleanup must not run through a symlinked parent directory"
        );

        // Dangling symlink parent must also be rejected immediately.
        let dangling_parent = dir.path().join("dangling_parent");
        symlink(dir.path().join("nonexistent_target"), &dangling_parent).unwrap();
        let err = StateStore::open(dangling_parent.join("subscriptions.json")).unwrap_err();
        assert!(err.contains("symbolic link"), "unexpected error: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_shared_state_parent_before_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        for mode in [0o1755, 0o0770, 0o0702] {
            let parent = root.path().join(mode.to_string());
            fs::create_dir(&parent).unwrap();
            let temp = parent.join(".subscriptions.json.tmp.sentinel");
            fs::write(&temp, b"leave alone").unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();

            let err = StateStore::open(parent.join("subscriptions.json")).unwrap_err();
            assert!(err.contains("use a dedicated state directory"), "{err}");
            assert_eq!(
                fs::metadata(&parent).unwrap().permissions().mode() & 0o7777,
                mode
            );
            assert_eq!(fs::read(&temp).unwrap(), b"leave alone");
        }
    }

    #[cfg(unix)]
    #[test]
    fn save_rejects_a_target_owned_by_another_uid() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state/subscriptions.json");
        let (store, _) = StateStore::open(path.clone()).unwrap();
        let original = fs::read(&path).unwrap();
        std::os::unix::fs::chown(&path, Some(65534), None).unwrap();

        let err = store.save(&PersistedState::empty()).unwrap_err();
        assert!(err.contains("owned by uid 65534, expected 0"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[cfg(windows)]
    #[test]
    fn windows_rejects_hard_links_and_validates_dacl_and_mic() {
        let sid = windows_platform::current_sddl_sid().unwrap();
        let elevated = windows_platform::is_elevated().unwrap();

        let strict_file = build_owner_only_sddl(&sid, false, elevated);
        assert!(windows_platform::sddl_satisfies_strict_dacl(&strict_file, false).unwrap());
        assert!(!windows_platform::sddl_satisfies_strict_dacl(&strict_file, true).unwrap());

        let strict_dir = build_owner_only_sddl(&sid, true, elevated);
        assert!(windows_platform::sddl_satisfies_strict_dacl(&strict_dir, true).unwrap());

        let unprotected = format!("D:(A;;GA;;;{sid})(A;;GA;;;SY)(A;;GA;;;BA)");
        assert!(!windows_platform::sddl_satisfies_strict_dacl(&unprotected, false).unwrap());

        let world_readable = format!("D:P(A;;GA;;;{sid})(A;;FR;;;WD)");
        assert!(!windows_platform::sddl_satisfies_strict_dacl(&world_readable, false).unwrap());

        let dir = tempfile::TempDir::new().unwrap();
        let precreated_dir = dir.path().join("precreated");
        fs::create_dir(&precreated_dir).unwrap();
        let seeded = precreated_dir.join("seeded.json");
        fs::write(
            &seeded,
            r#"{"version":1,"subscriptions":[],"verified_endpoints":[]}"#,
        )
        .unwrap();

        let (store, state_path) = if elevated {
            // Elevated processes must fail closed on pre-existing Medium-integrity objects.
            let err = StateStore::open(seeded).unwrap_err();
            assert!(
                err.contains("High Mandatory Integrity Label"),
                "unexpected error: {err}"
            );

            // An existing High-MIC directory with a weak DACL must be tightened in place.
            let weak_high_dir = dir.path().join("weak_high");
            let weak_high_sddl = format!(
                "D:(A;OICI;GA;;;{sid})(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)S:(ML;OICI;NWNR;;;HI)"
            );
            let desc = windows_platform::descriptor_from_sddl(&weak_high_sddl).unwrap();
            windows_platform::create_dir_with_descriptor(&weak_high_dir, &desc).unwrap();
            assert!(!windows_platform::is_dir_already_strict_protected(&weak_high_dir).unwrap());

            let state_path = weak_high_dir.join("subscriptions.json");
            let (store, _) = StateStore::open(state_path.clone()).unwrap();
            assert!(windows_platform::is_dir_already_strict_protected(&weak_high_dir).unwrap());

            (store, state_path)
        } else {
            // Non-elevated processes tighten pre-existing weak DACLs in place.
            assert!(!windows_platform::is_dir_already_strict_protected(&precreated_dir).unwrap());
            let (store, _) = StateStore::open(seeded.clone()).unwrap();
            store.save(&PersistedState::empty()).unwrap();
            assert!(windows_platform::is_dir_already_strict_protected(&precreated_dir).unwrap());

            (store, seeded)
        };
        let linked = state_path.with_file_name("linked.json");
        fs::hard_link(&state_path, &linked).unwrap();
        let open_err = StateStore::open(state_path).unwrap_err();
        assert!(
            open_err.contains("hard links"),
            "unexpected error: {open_err}"
        );
        let save_err = store.save(&PersistedState::empty()).unwrap_err();
        assert!(
            save_err.contains("hard links"),
            "unexpected error: {save_err}"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_elevated_save_rejects_existing_medium_state_file() {
        if !windows_platform::is_elevated().unwrap() {
            return;
        }
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state/subscriptions.json");
        let (store, _) = StateStore::open(path.clone()).unwrap();
        fs::remove_file(&path).unwrap();

        let staged = dir.path().join("staged.json");
        let original = b"original state";
        fs::write(&staged, original).unwrap();
        fs::rename(staged, &path).unwrap();
        let fixture_err = windows_platform::verify_existing_state_file(&path).unwrap_err();
        assert!(
            fixture_err.contains("High Mandatory Integrity Label"),
            "unexpected fixture error: {fixture_err}"
        );

        let err = store.save(&PersistedState::empty()).unwrap_err();
        assert!(err.contains("High Mandatory Integrity Label"), "{err}");
        assert_eq!(fs::read(&path).unwrap(), original);
    }

    #[tokio::test]
    async fn last_handle_drop_stops_writer_and_flushes_pending_state() {
        enum Writer {
            Idle,
            Notified,
            Debouncing,
        }
        for phase in [Writer::Idle, Writer::Notified, Writer::Debouncing] {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("state/subscriptions.json");
            let (store, _) = StateStore::open(path.clone()).unwrap();
            let handle = StoreHandle::spawn_with_debounce(store, Duration::from_secs(3600));
            let writer = handle.writer.lock().await.take().unwrap();
            let last = handle.clone();
            drop(handle);
            tokio::task::yield_now().await;
            assert!(!writer.is_finished());
            let mut state = PersistedState::empty();
            if !matches!(phase, Writer::Idle) {
                state
                    .subscriptions
                    .push(sample_subscription("last", 1_700_000_020));
                last.mark_dirty(state.clone());
                if matches!(phase, Writer::Debouncing) {
                    tokio::task::yield_now().await;
                }
            }
            drop(last);
            tokio::time::timeout(Duration::from_secs(5), writer)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(StateStore::open(path).unwrap().1, state);
        }
    }

    #[tokio::test]
    async fn group_commit_coalesces_dirty_updates_and_flushes_latest() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("state/subscriptions.json");
        let (store, _) = StateStore::open(path.clone()).unwrap();
        let handle = StoreHandle::spawn_with_debounce(store, Duration::from_millis(40));

        for i in 1..=20u64 {
            let state = PersistedState {
                version: STATE_VERSION,
                subscriptions: vec![sample_subscription(&format!("sub{i}"), 1_700_000_000 + i)],
                verified_endpoints: Vec::new(),
            };
            handle.mark_dirty(state);
        }

        handle.flush().await.unwrap();
        handle.shutdown().await.unwrap();
        assert!(handle.status_rx.borrow().closed);
        assert!(handle.writer.lock().await.is_none());

        let (_, loaded) = StateStore::open(path).unwrap();
        assert_eq!(loaded.subscriptions.len(), 1);
        assert_eq!(loaded.subscriptions[0].refresh_before, 1_700_000_020);
    }
}
