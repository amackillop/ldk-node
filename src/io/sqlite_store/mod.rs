// This file is Copyright its original authors, visible in version control history.
//
// This file is licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// http://www.apache.org/licenses/LICENSE-2.0> or the MIT license <LICENSE-MIT or
// http://opensource.org/licenses/MIT>, at your option. You may not use this file except in
// accordance with one or both of these licenses.

//! Objects related to [`SqliteStore`] live here.
use std::collections::HashMap;
use std::fmt;
#[cfg(test)]
use std::fs;
#[cfg(unix)]
use std::fs::OpenOptions;
use std::future::Future;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::panic::{catch_unwind, AssertUnwindSafe, RefUnwindSafe, UnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use lightning::io;
use lightning::util::persist::{
	KVStore, MigratableKVStore, PageToken, PaginatedKVStore, PaginatedListResponse,
};
use lightning_types::string::PrintableString;
use sqlite_thin::{named_params, Connection, DatabaseName};
use tokio::task::JoinHandle;

use crate::io::utils::{check_namespace_key_validity, create_dir_all_private};
use crate::logger::{log_debug, log_error, LdkLogger, Logger};
use crate::runtime::StoreRuntime;

mod migrations;

/// LDK Node's database file name.
pub const SQLITE_DB_FILE_NAME: &str = "ldk_node_data.sqlite";
/// LDK Node's table in which we store all data.
pub const KV_TABLE_NAME: &str = "ldk_node_data";

/// The default database file name.
pub const DEFAULT_SQLITE_DB_FILE_NAME: &str = "ldk_data.sqlite";

/// The default table in which we store all data.
pub const DEFAULT_KV_TABLE_NAME: &str = "ldk_data";

// The current SQLite `user_version`, which we can use if we'd ever need to do a schema migration.
const SCHEMA_USER_VERSION: u16 = 3;

// The number of entries returned per page in paginated list operations.
const PAGE_SIZE: usize = 50;

const REQUESTED_JOURNAL_MODE: &str = "wal";
const REQUESTED_SYNCHRONOUS_NAME: &str = "FULL";
// External numeric value returned by `PRAGMA synchronous` for FULL (SQLite pragma docs).
const REQUESTED_SYNCHRONOUS_CODE: i64 = 2;

/// Error returned inside [`io::Error`] when SQLite does not adopt the durability pragmas
/// [`SqliteStore`] requires.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DurabilityModeError {
	/// SQLite kept a different `journal_mode` than requested (for example on a filesystem
	/// without shared-memory support).
	JournalModeMismatch {
		/// The `journal_mode` requested by [`SqliteStore`].
		requested: &'static str,
		/// The effective `journal_mode` reported by SQLite.
		effective: String,
	},
	/// SQLite kept a different `synchronous` level than requested.
	SynchronousMismatch {
		/// The `synchronous` level name requested by [`SqliteStore`].
		requested: &'static str,
		/// The numeric `PRAGMA synchronous` code requested by [`SqliteStore`].
		requested_code: i64,
		/// The effective numeric `PRAGMA synchronous` code reported by SQLite.
		effective_code: i64,
	},
}

impl fmt::Display for DurabilityModeError {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		match self {
			Self::JournalModeMismatch { requested, effective } => write!(
				f,
				"SQLite journal_mode mismatch: requested \"{}\", effective \"{}\"",
				requested, effective
			),
			Self::SynchronousMismatch { requested, requested_code, effective_code } => write!(
				f,
				"SQLite synchronous mismatch: requested {} ({}), effective {} ({})",
				requested,
				requested_code,
				synchronous_level_name(*effective_code),
				effective_code
			),
		}
	}
}

impl std::error::Error for DurabilityModeError {}

pub(crate) fn synchronous_level_name(code: i64) -> &'static str {
	match code {
		0 => "OFF",
		1 => "NORMAL",
		2 => "FULL",
		3 => "EXTRA",
		_ => "UNKNOWN",
	}
}

fn verify_journal_mode(effective: String) -> Result<(), DurabilityModeError> {
	if effective.eq_ignore_ascii_case(REQUESTED_JOURNAL_MODE) {
		Ok(())
	} else {
		Err(DurabilityModeError::JournalModeMismatch {
			requested: REQUESTED_JOURNAL_MODE,
			effective,
		})
	}
}

fn verify_synchronous_code(effective_code: i64) -> Result<(), DurabilityModeError> {
	if effective_code == REQUESTED_SYNCHRONOUS_CODE {
		Ok(())
	} else {
		Err(DurabilityModeError::SynchronousMismatch {
			requested: REQUESTED_SYNCHRONOUS_NAME,
			requested_code: REQUESTED_SYNCHRONOUS_CODE,
			effective_code,
		})
	}
}

fn configure_durability(connection: &Connection) -> io::Result<()> {
	let effective_journal_mode: String = connection
		.pragma_update_and_check(
			Some(DatabaseName::Main),
			"journal_mode",
			REQUESTED_JOURNAL_MODE,
			|row| row.get(0),
		)
		.map_err(|e| {
			let msg =
				format!("Failed to set PRAGMA journal_mode={}: {}", REQUESTED_JOURNAL_MODE, e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;
	verify_journal_mode(effective_journal_mode)
		.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

	// Explicit FULL overrides builds compiled with SQLITE_DEFAULT_WAL_SYNCHRONOUS=1 (NORMAL).
	let main = Some(DatabaseName::Main);
	connection.pragma_update(main, "synchronous", REQUESTED_SYNCHRONOUS_NAME).map_err(|e| {
		let msg = format!("Failed to set PRAGMA synchronous={}: {}", REQUESTED_SYNCHRONOUS_NAME, e);
		io::Error::new(io::ErrorKind::Other, msg)
	})?;
	let effective_synchronous: i64 = connection
		.pragma_query_value(Some(DatabaseName::Main), "synchronous", |row| row.get(0))
		.map_err(|e| {
			let msg = format!("Failed to read PRAGMA synchronous: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;
	verify_synchronous_code(effective_synchronous)
		.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;

	Ok(())
}

/// A [`KVStore`] implementation that writes to and reads from an [SQLite] database.
///
/// [SQLite]: https://sqlite.org
pub struct SqliteStore {
	inner: Arc<SqliteStoreInner>,
	// Drive I/O independently of synchronous callers that can exhaust their blocking pool.
	internal_runtime: Arc<StoreRuntime>,

	// Version counter to ensure that writes are applied in the correct order. It is assumed that read and list
	// operations aren't sensitive to the order of execution.
	next_write_version: AtomicU64,
	logger: Arc<Logger>,
}

impl SqliteStore {
	/// Constructs a new [`SqliteStore`].
	///
	/// If not already existing, a new SQLite database will be created in the given `data_dir` under the
	/// given `db_file_name` (or the default to [`DEFAULT_SQLITE_DB_FILE_NAME`] if set to `None`).
	///
	/// SQLite's `:memory:` database name and `file:` URI filenames are not supported.
	///
	/// Configures `journal_mode=WAL` and `synchronous=FULL` on the connection and refuses to open
	/// (returning an [`io::Error`] wrapping [`DurabilityModeError`]) if SQLite reports different
	/// effective settings.
	///
	/// Similarly, the given `kv_table_name` will be used or default to [`DEFAULT_KV_TABLE_NAME`].
	pub fn new(
		data_dir: PathBuf, db_file_name: Option<String>, kv_table_name: Option<String>,
	) -> io::Result<Self> {
		let inner = Arc::new(SqliteStoreInner::new(data_dir, db_file_name, kv_table_name)?);
		let internal_runtime = Arc::new(StoreRuntime::new("ldk-node-sqlite-runtime", 2, "SQLite")?);

		let next_write_version = AtomicU64::new(1);
		let logger = Arc::new(Logger::new_log_facade());
		Ok(Self { inner, internal_runtime, next_write_version, logger })
	}

	/// Has the store log to `logger` instead of the `log` facade.
	pub(crate) fn with_logger(mut self, logger: Arc<Logger>) -> Self {
		self.logger = logger;
		self
	}

	fn build_locking_key(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> String {
		format!("{}#{}#{}", primary_namespace, secondary_namespace, key)
	}

	fn get_new_version_and_lock_ref(&self, locking_key: String) -> (Arc<Mutex<u64>>, u64) {
		let version = self.next_write_version.fetch_add(1, Ordering::Relaxed);
		if version == u64::MAX {
			panic!("SqliteStore version counter overflowed");
		}

		// Get a reference to the inner lock. We do this early so that the arc can double as an in-flight counter for
		// cleaning up unused locks.
		let inner_lock_ref = self.inner.get_inner_lock_ref(locking_key);

		(inner_lock_ref, version)
	}

	/// Queues a removal for the next batch, and starts a task to run it if there is none.
	fn queue_lazy_removal(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> io::Result<()> {
		check_namespace_key_validity(primary_namespace, secondary_namespace, Some(key), "remove")?;
		let locking_key = self.build_locking_key(primary_namespace, secondary_namespace, key);

		let mut lazy_removals = self.inner.lazy_removals.lock().expect("lock");
		let is_idle = lazy_removals.is_none();
		// The version is taken with the queue locked, so an entry replaced here is always an older one. Its lock
		// reference must also go before the queue is unlocked, or the batch counts it and keeps the key's lock.
		let (inner_lock_ref, version) = self.get_new_version_and_lock_ref(locking_key.clone());
		let removal = LazyRemoval {
			primary_namespace: primary_namespace.to_string(),
			secondary_namespace: secondary_namespace.to_string(),
			key: key.to_string(),
			inner_lock_ref,
			version,
		};
		drop(lazy_removals.get_or_insert_with(HashMap::new).insert(locking_key, removal));
		drop(lazy_removals);

		if is_idle {
			let worker = self.inner.lazy_removal_worker();
			let logger = Arc::clone(&self.logger);
			self.internal_runtime.handle().spawn_blocking(move || worker.run_lazy_removals(logger));
		}
		Ok(())
	}

	/// Returns the data directory.
	pub fn get_data_dir(&self) -> PathBuf {
		self.inner.data_dir.clone()
	}

	#[cfg(test)]
	pub(crate) fn keep_data_dir_on_drop(&self) {
		self.inner.keep_dir_on_drop.store(true, Ordering::Relaxed);
	}
}

// The logger may hold a caller's `LogWriter`, which opts out of both. Nothing in the store depends on its state.
impl RefUnwindSafe for SqliteStore {}
impl UnwindSafe for SqliteStore {}

impl Drop for SqliteStore {
	fn drop(&mut self) {
		// Next store has its own versions, so late batches must not run; waiting on the gate also
		// drains any batch's upgraded `Arc<Mutex<Connection>>` before `self.inner` drops.
		self.inner.is_closed.store(true, Ordering::Release);
		drop(self.inner.lazy_connection_gate.lock());
		drop(self.inner.connection.lock());
	}
}

impl KVStore for SqliteStore {
	fn read(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> impl Future<Output = Result<Vec<u8>, io::Error>> + 'static + Send {
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = Arc::clone(&self.internal_runtime);
		let fut = runtime.handle().spawn_blocking(move || {
			inner.read_internal(&primary_namespace, &secondary_namespace, &key)
		});
		async move {
			let _runtime = runtime;
			fut.await.unwrap_or_else(|e| {
				let msg = format!("Failed to IO operation due join error: {}", e);
				Err(io::Error::new(io::ErrorKind::Other, msg))
			})
		}
	}

	fn write(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		let locking_key = self.build_locking_key(primary_namespace, secondary_namespace, key);
		let (inner_lock_ref, version) = self.get_new_version_and_lock_ref(locking_key.clone());
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let key = key.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = Arc::clone(&self.internal_runtime);
		let fut = runtime.handle().spawn_blocking(move || {
			inner.write_internal(
				inner_lock_ref,
				locking_key,
				version,
				&primary_namespace,
				&secondary_namespace,
				&key,
				buf,
			)
		});
		async move {
			let _runtime = runtime;
			fut.await.unwrap_or_else(|e| {
				let msg = format!("Failed to IO operation due join error: {}", e);
				Err(io::Error::new(io::ErrorKind::Other, msg))
			})
		}
	}

	fn remove(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str, lazy: bool,
	) -> impl Future<Output = Result<(), io::Error>> + 'static + Send {
		enum Removal {
			Queued(io::Result<()>),
			Running(JoinHandle<io::Result<()>>),
		}

		let runtime = Arc::clone(&self.internal_runtime);
		let removal = if lazy {
			Removal::Queued(self.queue_lazy_removal(primary_namespace, secondary_namespace, key))
		} else {
			let locking_key = self.build_locking_key(primary_namespace, secondary_namespace, key);
			let (inner_lock_ref, version) = self.get_new_version_and_lock_ref(locking_key.clone());
			let primary_namespace = primary_namespace.to_string();
			let secondary_namespace = secondary_namespace.to_string();
			let key = key.to_string();
			let inner = Arc::clone(&self.inner);
			Removal::Running(runtime.handle().spawn_blocking(move || {
				inner.remove_internal(
					inner_lock_ref,
					locking_key,
					version,
					&primary_namespace,
					&secondary_namespace,
					&key,
				)
			}))
		};
		async move {
			let _runtime = runtime;
			match removal {
				Removal::Queued(res) => res,
				Removal::Running(fut) => fut.await.unwrap_or_else(|e| {
					let msg = format!("Failed to IO operation due join error: {}", e);
					Err(io::Error::new(io::ErrorKind::Other, msg))
				}),
			}
		}
	}

	fn list(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> impl Future<Output = Result<Vec<String>, io::Error>> + 'static + Send {
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = Arc::clone(&self.internal_runtime);
		let fut = runtime
			.handle()
			.spawn_blocking(move || inner.list_internal(&primary_namespace, &secondary_namespace));
		async move {
			let _runtime = runtime;
			fut.await.unwrap_or_else(|e| {
				let msg = format!("Failed to IO operation due join error: {}", e);
				Err(io::Error::new(io::ErrorKind::Other, msg))
			})
		}
	}
}

impl PaginatedKVStore for SqliteStore {
	fn list_paginated(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> impl Future<Output = Result<PaginatedListResponse, io::Error>> + 'static + Send {
		let primary_namespace = primary_namespace.to_string();
		let secondary_namespace = secondary_namespace.to_string();
		let inner = Arc::clone(&self.inner);
		let runtime = Arc::clone(&self.internal_runtime);
		let fut = runtime.handle().spawn_blocking(move || {
			inner.list_paginated_internal(&primary_namespace, &secondary_namespace, page_token)
		});
		async move {
			let _runtime = runtime;
			fut.await.unwrap_or_else(|e| {
				let msg = format!("Failed to IO operation due join error: {}", e);
				Err(io::Error::new(io::ErrorKind::Other, msg))
			})
		}
	}
}

impl MigratableKVStore for SqliteStore {
	fn list_all_keys(
		&self,
	) -> impl Future<Output = Result<Vec<(String, String, String)>, io::Error>> + 'static + Send
	{
		let inner = Arc::clone(&self.inner);
		let runtime = Arc::clone(&self.internal_runtime);
		let fut = runtime.handle().spawn_blocking(move || inner.list_all_keys_internal());
		async move {
			let _runtime = runtime;
			fut.await.unwrap_or_else(|e| {
				let msg = format!("Failed to IO operation due join error: {}", e);
				Err(io::Error::new(io::ErrorKind::Other, msg))
			})
		}
	}
}

struct LazyRemoval {
	primary_namespace: String,
	secondary_namespace: String,
	key: String,
	inner_lock_ref: Arc<Mutex<u64>>,
	version: u64,
}

enum BatchError {
	Failed(io::Error),
	StoreDropped,
}

struct SqliteStoreInner {
	connection: Arc<Mutex<Connection>>,
	data_dir: PathBuf,
	kv_table_name: String,
	write_version_locks: Arc<Mutex<HashMap<String, Arc<Mutex<u64>>>>>,
	next_sort_order: AtomicI64,
	// The removals waiting for the next batch by their locking key, or `None` if no task is there to run one.
	lazy_removals: Arc<Mutex<Option<HashMap<String, LazyRemoval>>>>,
	// Set when the store is dropped. Checked under `lazy_connection_gate` before upgrading `connection`.
	is_closed: Arc<AtomicBool>,
	// Serializes a lazy batch's upgrade, transaction, and drop of `connection` against `SqliteStore::drop`.
	lazy_connection_gate: Arc<Mutex<()>>,
	#[cfg(test)]
	keep_dir_on_drop: AtomicBool,
}

struct LazyRemovalWorker {
	connection: Weak<Mutex<Connection>>,
	kv_table_name: String,
	write_version_locks: Arc<Mutex<HashMap<String, Arc<Mutex<u64>>>>>,
	lazy_removals: Arc<Mutex<Option<HashMap<String, LazyRemoval>>>>,
	is_closed: Arc<AtomicBool>,
	lazy_connection_gate: Arc<Mutex<()>>,
}

impl SqliteStoreInner {
	fn new(
		data_dir: PathBuf, db_file_name: Option<String>, kv_table_name: Option<String>,
	) -> io::Result<Self> {
		let db_file_name = db_file_name.unwrap_or(DEFAULT_SQLITE_DB_FILE_NAME.to_string());
		let mut db_file_path = data_dir.clone();
		db_file_path.push(&db_file_name);
		if db_file_name == ":memory:"
			|| db_file_name.starts_with("file:")
			|| db_file_path.to_string_lossy().starts_with("file:")
		{
			return Err(io::Error::new(
				io::ErrorKind::InvalidInput,
				"SQLite :memory: and file: database names are not supported",
			));
		}
		let kv_table_name = kv_table_name.unwrap_or(DEFAULT_KV_TABLE_NAME.to_string());

		create_dir_all_private(&data_dir).map_err(|e| {
			let msg = format!(
				"Failed to create database destination directory {}: {}",
				data_dir.display(),
				e
			);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;
		#[cfg(unix)]
		match OpenOptions::new().create_new(true).write(true).mode(0o600).open(&db_file_path) {
			Ok(_) => {},
			Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {},
			Err(e) => {
				let msg =
					format!("Failed to create database file {}: {}", db_file_path.display(), e);
				return Err(io::Error::new(io::ErrorKind::Other, msg));
			},
		}

		let mut connection = Connection::open(db_file_path.clone()).map_err(|e| {
			let msg =
				format!("Failed to open/create database file {}: {}", db_file_path.display(), e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		configure_durability(&connection)?;

		let sql = format!("SELECT user_version FROM pragma_user_version");
		let version_res: u16 = connection.query_row(&sql, [], |row| row.get(0)).map_err(|e| {
			let msg = format!("Failed to read PRAGMA user_version: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		if version_res == 0 {
			// New database, set our SCHEMA_USER_VERSION and continue
			connection.pragma_update(None, "user_version", SCHEMA_USER_VERSION).map_err(|e| {
				let msg = format!("Failed to set PRAGMA user_version: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?;
		} else if version_res < SCHEMA_USER_VERSION {
			migrations::migrate_schema(
				&mut connection,
				&kv_table_name,
				version_res,
				SCHEMA_USER_VERSION,
			)?;
		} else if version_res > SCHEMA_USER_VERSION {
			let msg = format!(
				"Failed to open database: incompatible schema version {}. Expected: {}",
				version_res, SCHEMA_USER_VERSION
			);
			return Err(io::Error::new(io::ErrorKind::Other, msg));
		}

		let sql = format!(
			"CREATE TABLE IF NOT EXISTS {} (
			primary_namespace TEXT NOT NULL,
			secondary_namespace TEXT DEFAULT \"\" NOT NULL,
			key TEXT NOT NULL CHECK (key <> ''),
			value BLOB,
			sort_order INTEGER NOT NULL DEFAULT 0,
			PRIMARY KEY ( primary_namespace, secondary_namespace, key )
			);",
			kv_table_name
		);

		connection.execute(&sql, []).map_err(|e| {
			let msg = format!("Failed to create table {}: {}", kv_table_name, e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		// Create composite index for paginated listing (IF NOT EXISTS for idempotency)
		let sql = format!(
			"CREATE INDEX IF NOT EXISTS idx_{}_paginated ON {} (primary_namespace, secondary_namespace, sort_order DESC, key ASC)",
			kv_table_name, kv_table_name
		);

		connection.execute(&sql, []).map_err(|e| {
			let msg = format!("Failed to create index on table {}: {}", kv_table_name, e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		let max_sort_order: i64 = connection
			.query_row(
				&format!("SELECT COALESCE(MAX(sort_order), 0) FROM {}", kv_table_name),
				[],
				|row| row.get(0),
			)
			.map_err(|e| {
				let msg = format!("Failed to read max sort_order from {}: {}", kv_table_name, e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?;
		let next_sort_order = AtomicI64::new(max_sort_order + 1);

		let connection = Arc::new(Mutex::new(connection));
		let write_version_locks = Arc::new(Mutex::new(HashMap::new()));
		Ok(Self {
			connection,
			data_dir,
			kv_table_name,
			write_version_locks,
			next_sort_order,
			lazy_removals: Arc::new(Mutex::new(None)),
			is_closed: Arc::new(AtomicBool::new(false)),
			lazy_connection_gate: Arc::new(Mutex::new(())),
			#[cfg(test)]
			keep_dir_on_drop: AtomicBool::new(false),
		})
	}

	fn lazy_removal_worker(&self) -> LazyRemovalWorker {
		LazyRemovalWorker {
			connection: Arc::downgrade(&self.connection),
			kv_table_name: self.kv_table_name.clone(),
			write_version_locks: Arc::clone(&self.write_version_locks),
			lazy_removals: Arc::clone(&self.lazy_removals),
			is_closed: Arc::clone(&self.is_closed),
			lazy_connection_gate: Arc::clone(&self.lazy_connection_gate),
		}
	}

	fn get_inner_lock_ref(&self, locking_key: String) -> Arc<Mutex<u64>> {
		let mut outer_lock = self.write_version_locks.lock().expect("lock");
		Arc::clone(&outer_lock.entry(locking_key).or_default())
	}

	fn read_internal(
		&self, primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> io::Result<Vec<u8>> {
		check_namespace_key_validity(primary_namespace, secondary_namespace, Some(key), "read")?;

		let locked_conn = self.connection.lock().expect("lock");
		let sql =
			format!("SELECT value FROM {} WHERE primary_namespace=:primary_namespace AND secondary_namespace=:secondary_namespace AND key=:key;",
			self.kv_table_name);

		let mut stmt = locked_conn.prepare_cached(&sql).map_err(|e| {
			let msg = format!("Failed to prepare statement: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		let res = stmt
			.query_row(
				named_params! {
					":primary_namespace": primary_namespace,
					":secondary_namespace": secondary_namespace,
					":key": key,
				},
				|row| row.get(0),
			)
			.map_err(|e| match e {
				sqlite_thin::Error::QueryReturnedNoRows => {
					let msg = format!(
						"Failed to read as key could not be found: {}/{}/{}",
						PrintableString(primary_namespace),
						PrintableString(secondary_namespace),
						PrintableString(key)
					);
					io::Error::new(io::ErrorKind::NotFound, msg)
				},
				e => {
					let msg = format!(
						"Failed to read from key {}/{}/{}: {}",
						PrintableString(primary_namespace),
						PrintableString(secondary_namespace),
						PrintableString(key),
						e
					);
					io::Error::new(io::ErrorKind::Other, msg)
				},
			})?;
		Ok(res)
	}

	fn write_internal(
		&self, inner_lock_ref: Arc<Mutex<u64>>, locking_key: String, version: u64,
		primary_namespace: &str, secondary_namespace: &str, key: &str, buf: Vec<u8>,
	) -> io::Result<()> {
		if let Err(e) =
			check_namespace_key_validity(primary_namespace, secondary_namespace, Some(key), "write")
		{
			self.clean_locks(inner_lock_ref, locking_key);
			return Err(e.into());
		}

		self.execute_locked_write(inner_lock_ref, locking_key, version, || {
			let locked_conn = self.connection.lock().expect("lock");

			let sort_order = self.next_sort_order.fetch_add(1, Ordering::Relaxed);

			let sql = format!(
				"INSERT INTO {} (primary_namespace, secondary_namespace, key, value, sort_order) \
				 VALUES (:primary_namespace, :secondary_namespace, :key, :value, :sort_order) \
				 ON CONFLICT(primary_namespace, secondary_namespace, key) DO UPDATE SET value = excluded.value;",
				self.kv_table_name
			);

			let mut stmt = locked_conn.prepare_cached(&sql).map_err(|e| {
				let msg = format!("Failed to prepare statement: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?;

			stmt.execute(named_params! {
				":primary_namespace": primary_namespace,
				":secondary_namespace": secondary_namespace,
				":key": key,
				":value": buf,
				":sort_order": sort_order,
			})
			.map(|_| ())
			.map_err(|e| {
				let msg = format!(
					"Failed to write to key {}/{}/{}: {}",
					PrintableString(primary_namespace),
					PrintableString(secondary_namespace),
					PrintableString(key),
					e
				);
				io::Error::new(io::ErrorKind::Other, msg)
			})
		})
	}

	fn remove_internal(
		&self, inner_lock_ref: Arc<Mutex<u64>>, locking_key: String, version: u64,
		primary_namespace: &str, secondary_namespace: &str, key: &str,
	) -> io::Result<()> {
		if let Err(e) = check_namespace_key_validity(
			primary_namespace,
			secondary_namespace,
			Some(key),
			"remove",
		) {
			self.clean_locks(inner_lock_ref, locking_key);
			return Err(e.into());
		}

		self.execute_locked_write(inner_lock_ref, locking_key, version, || {
			let locked_conn = self.connection.lock().expect("lock");
			delete_key(
				&locked_conn,
				&self.kv_table_name,
				primary_namespace,
				secondary_namespace,
				key,
			)
		})
	}

	fn list_internal(
		&self, primary_namespace: &str, secondary_namespace: &str,
	) -> io::Result<Vec<String>> {
		check_namespace_key_validity(primary_namespace, secondary_namespace, None, "list")?;

		let locked_conn = self.connection.lock().expect("lock");

		let sql = format!(
			"SELECT key FROM {} WHERE primary_namespace=:primary_namespace AND secondary_namespace=:secondary_namespace",
			self.kv_table_name
		);
		let mut stmt = locked_conn.prepare_cached(&sql).map_err(|e| {
			let msg = format!("Failed to prepare statement: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		let mut keys = Vec::new();

		let rows_iter = stmt
			.query_map(
				named_params! {
						":primary_namespace": primary_namespace,
						":secondary_namespace": secondary_namespace,
				},
				|row| row.get(0),
			)
			.map_err(|e| {
				let msg = format!("Failed to retrieve queried rows: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?;

		for k in rows_iter {
			keys.push(k.map_err(|e| {
				let msg = format!("Failed to retrieve queried rows: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?);
		}

		Ok(keys)
	}

	fn list_all_keys_internal(&self) -> io::Result<Vec<(String, String, String)>> {
		let locked_conn = self.connection.lock().expect("lock");

		let sql = format!(
			"SELECT primary_namespace, secondary_namespace, key FROM {}",
			self.kv_table_name
		);
		let count_sql = format!("SELECT COUNT(*) FROM {}", self.kv_table_name);
		let count = locked_conn
			.query_row(&count_sql, [], |row| {
				let count: i64 = row.get(0)?;
				usize::try_from(count)
					.map_err(|_| sqlite_thin::Error::IntegralValueOutOfRange(0, count))
			})
			.map_err(|e| {
				let msg = format!("Failed to count rows: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?;

		let mut stmt = locked_conn.prepare_cached(&sql).map_err(|e| {
			let msg = format!("Failed to prepare statement: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;

		let mut keys = Vec::with_capacity(count);
		let rows_iter =
			stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?))).map_err(|e| {
				let msg = format!("Failed to retrieve queried rows: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?;

		for key in rows_iter {
			keys.push(key.map_err(|e| {
				let msg = format!("Failed to retrieve queried rows: {}", e);
				io::Error::new(io::ErrorKind::Other, msg)
			})?);
		}

		Ok(keys)
	}

	fn list_paginated_internal(
		&self, primary_namespace: &str, secondary_namespace: &str, page_token: Option<PageToken>,
	) -> io::Result<PaginatedListResponse> {
		check_namespace_key_validity(
			primary_namespace,
			secondary_namespace,
			None,
			"list_paginated",
		)?;

		let locked_conn = self.connection.lock().expect("lock");

		// Fetch one extra row beyond PAGE_SIZE to determine whether a next page exists.
		let fetch_limit = (PAGE_SIZE + 1) as i64;

		let mut entries: Vec<(String, i64)> = match page_token {
			Some(ref token) => {
				let token_sort_order: i64 = token.as_str().parse().map_err(|_| {
					let msg = format!("Invalid page token: {}", token.as_str());
					io::Error::new(io::ErrorKind::InvalidInput, msg)
				})?;
				let sql = format!(
					"SELECT key, sort_order FROM {} \
					 WHERE primary_namespace=:primary_namespace \
					 AND secondary_namespace=:secondary_namespace \
					 AND sort_order < :token_sort_order \
					 ORDER BY sort_order DESC, key ASC \
					 LIMIT :limit",
					self.kv_table_name
				);
				let mut stmt = locked_conn.prepare_cached(&sql).map_err(|e| {
					let msg = format!("Failed to prepare statement: {}", e);
					io::Error::new(io::ErrorKind::Other, msg)
				})?;

				let rows = stmt
					.query_map(
						named_params! {
							":primary_namespace": primary_namespace,
							":secondary_namespace": secondary_namespace,
							":token_sort_order": token_sort_order,
							":limit": fetch_limit,
						},
						|row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
					)
					.map_err(|e| {
						let msg = format!("Failed to retrieve queried rows: {}", e);
						io::Error::new(io::ErrorKind::Other, msg)
					})?;

				rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
					let msg = format!("Failed to retrieve queried rows: {}", e);
					io::Error::new(io::ErrorKind::Other, msg)
				})?
			},
			None => {
				let sql = format!(
					"SELECT key, sort_order FROM {} \
					 WHERE primary_namespace=:primary_namespace \
					 AND secondary_namespace=:secondary_namespace \
					 ORDER BY sort_order DESC, key ASC \
					 LIMIT :limit",
					self.kv_table_name
				);
				let mut stmt = locked_conn.prepare_cached(&sql).map_err(|e| {
					let msg = format!("Failed to prepare statement: {}", e);
					io::Error::new(io::ErrorKind::Other, msg)
				})?;

				let rows = stmt
					.query_map(
						named_params! {
							":primary_namespace": primary_namespace,
							":secondary_namespace": secondary_namespace,
							":limit": fetch_limit,
						},
						|row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)),
					)
					.map_err(|e| {
						let msg = format!("Failed to retrieve queried rows: {}", e);
						io::Error::new(io::ErrorKind::Other, msg)
					})?;

				rows.collect::<Result<Vec<_>, _>>().map_err(|e| {
					let msg = format!("Failed to retrieve queried rows: {}", e);
					io::Error::new(io::ErrorKind::Other, msg)
				})?
			},
		};

		let has_more = entries.len() > PAGE_SIZE;
		entries.truncate(PAGE_SIZE);

		let next_page_token = if has_more {
			let (_, last_sort_order) = *entries.last().expect("must be non-empty");
			Some(PageToken::new(last_sort_order.to_string()))
		} else {
			None
		};

		let keys = entries.into_iter().map(|(k, _)| k).collect();
		Ok(PaginatedListResponse { keys, next_page_token })
	}

	fn execute_locked_write<F: FnOnce() -> Result<(), lightning::io::Error>>(
		&self, inner_lock_ref: Arc<Mutex<u64>>, locking_key: String, version: u64, callback: F,
	) -> Result<(), lightning::io::Error> {
		let res = {
			let mut last_written_version = inner_lock_ref.lock().expect("lock");

			// Check if we already have a newer version written/removed. This is used in async contexts to realize eventual
			// consistency.
			let is_stale_version = version <= *last_written_version;

			// If the version is not stale, we execute the callback. Otherwise we can and must skip writing.
			if is_stale_version {
				Ok(())
			} else {
				callback().map(|_| {
					*last_written_version = version;
				})
			}
		};

		self.clean_locks(inner_lock_ref, locking_key);

		res
	}

	fn clean_locks(&self, inner_lock_ref: Arc<Mutex<u64>>, locking_key: String) {
		clean_locks(&self.write_version_locks, inner_lock_ref, locking_key);
	}
}

impl LazyRemovalWorker {
	/// Runs the waiting lazy removals as one batch, and starts another task if more came in since.
	fn run_lazy_removals(self, logger: Arc<Logger>) {
		let batch = self.lazy_removals.lock().expect("lock").as_mut().map(std::mem::take);
		let batch = batch.unwrap_or_default();
		let batch_len = batch.len();
		// A panic poisons the locks that were held, so whatever they guard is not used again.
		let res = catch_unwind(AssertUnwindSafe(|| self.remove_batch(batch)));

		let is_idle = {
			let mut lazy_removals = self.lazy_removals.lock().expect("lock");
			if lazy_removals.as_ref().is_some_and(HashMap::is_empty) {
				*lazy_removals = None;
			}
			lazy_removals.is_none()
		};
		if !is_idle {
			// A new task rather than a loop, so that it queues behind the operations waiting for a thread.
			let next_logger = Arc::clone(&logger);
			tokio::task::spawn_blocking(move || self.run_lazy_removals(next_logger));
		}

		match res {
			Ok(Ok(())) => {},
			Ok(Err(BatchError::Failed(e))) => {
				log_error!(
					logger,
					"Gave up on {} lazy removals, their keys stay: {}",
					batch_len,
					e
				);
			},
			Ok(Err(BatchError::StoreDropped)) => {
				log_debug!(logger, "Dropped {} lazy removals with the store", batch_len);
			},
			Err(panic) => {
				let message = panic
					.downcast_ref::<String>()
					.map(String::as_str)
					.or_else(|| panic.downcast_ref::<&str>().copied())
					.unwrap_or("no message");
				log_error!(logger, "A batch of {} lazy removals panicked: {}", batch_len, message);
			},
		}
	}

	/// Deletes the keys that were not written or removed since, all of them or none.
	///
	/// Must not run twice at once: it waits for a key's lock while it holds others. All other operations hold
	/// one at most, and never wait for one while they hold the connection, so they cannot deadlock with it.
	fn remove_batch(&self, batch: HashMap<String, LazyRemoval>) -> Result<(), BatchError> {
		let res = {
			let mut current = batch
				.values()
				.map(|removal| (removal, removal.inner_lock_ref.lock().expect("lock")))
				.filter(|(removal, last_written_version)| removal.version > **last_written_version)
				.collect::<Vec<_>>();
			self.delete_in_transaction(current.iter().map(|(removal, _)| *removal)).map(|()| {
				for (removal, last_written_version) in current.iter_mut() {
					**last_written_version = removal.version;
				}
			})
		};

		for (locking_key, removal) in batch {
			clean_locks(&self.write_version_locks, removal.inner_lock_ref, locking_key);
		}

		res
	}

	fn delete_in_transaction<'a>(
		&self, removals: impl Iterator<Item = &'a LazyRemoval>,
	) -> Result<(), BatchError> {
		// `_gate` must outlive `connection` so `SqliteStore::drop` cannot observe an unlocked gate
		// while this task still holds a strong `Arc<Mutex<Connection>>`.
		let _gate = self.lazy_connection_gate.lock().expect("lock");
		if self.is_closed.load(Ordering::Acquire) {
			return Err(BatchError::StoreDropped);
		}
		let Some(connection) = self.connection.upgrade() else {
			return Err(BatchError::StoreDropped);
		};
		let mut locked_conn = connection.lock().expect("lock");
		if self.is_closed.load(Ordering::Acquire) {
			return Err(BatchError::StoreDropped);
		}
		let res = self.delete_and_commit(&mut locked_conn, removals);
		// A transaction left open would swallow every later write, each reported as done and none durable. The
		// panic poisons the connection's lock, so they fail instead.
		assert!(locked_conn.is_autocommit(), "Transaction left open after {:?}", res);
		res.map_err(BatchError::Failed)
	}

	fn delete_and_commit<'a>(
		&self, connection: &mut Connection, removals: impl Iterator<Item = &'a LazyRemoval>,
	) -> io::Result<()> {
		let transaction = connection.transaction().map_err(|e| {
			let msg = format!("Failed to start transaction: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})?;
		for removal in removals {
			delete_key(
				&transaction,
				&self.kv_table_name,
				&removal.primary_namespace,
				&removal.secondary_namespace,
				&removal.key,
			)?;
		}
		transaction.commit().map_err(|e| {
			let msg = format!("Failed to commit transaction: {}", e);
			io::Error::new(io::ErrorKind::Other, msg)
		})
	}
}

fn delete_key(
	connection: &Connection, kv_table_name: &str, primary_namespace: &str,
	secondary_namespace: &str, key: &str,
) -> io::Result<()> {
	let sql = format!(
		"DELETE FROM {} WHERE primary_namespace=:primary_namespace AND secondary_namespace=:secondary_namespace AND key=:key;",
		kv_table_name
	);

	let mut stmt = connection.prepare_cached(&sql).map_err(|e| {
		let msg = format!("Failed to prepare statement: {}", e);
		io::Error::new(io::ErrorKind::Other, msg)
	})?;

	stmt.execute(named_params! {
		":primary_namespace": primary_namespace,
		":secondary_namespace": secondary_namespace,
		":key": key,
	})
	.map_err(|e| {
		let msg = format!(
			"Failed to delete key {}/{}/{}: {}",
			PrintableString(primary_namespace),
			PrintableString(secondary_namespace),
			PrintableString(key),
			e
		);
		io::Error::new(io::ErrorKind::Other, msg)
	})?;
	Ok(())
}

fn clean_locks(
	write_version_locks: &Mutex<HashMap<String, Arc<Mutex<u64>>>>, inner_lock_ref: Arc<Mutex<u64>>,
	locking_key: String,
) {
	// If there no arcs in use elsewhere, this means that there are no in-flight writes. We can remove the map entry
	// to prevent leaking memory. The outer lock is obtained first, to avoid a new arc being cloned after we've already
	// counted. Our own arc is dropped before counting, so two operations finishing at the same time can't each count
	// the other's arc and both keep the entry.
	let mut outer_lock = write_version_locks.lock().expect("lock");
	debug_assert!(Arc::strong_count(&inner_lock_ref) >= 2, "Unexpected SqliteStore strong count");
	drop(inner_lock_ref);

	if outer_lock.get(&locking_key).is_some_and(|lock| Arc::strong_count(lock) == 1) {
		outer_lock.remove(&locking_key);
	}
}

#[cfg(test)]
pub(crate) struct TempDirGuard(pub(crate) PathBuf);

#[cfg(test)]
impl Drop for TempDirGuard {
	fn drop(&mut self) {
		let _ = fs::remove_dir_all(&self.0);
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::io::test_utils::{
		do_read_write_remove_list_persist, do_test_store, random_storage_path,
	};

	impl Drop for SqliteStoreInner {
		fn drop(&mut self) {
			if self.keep_dir_on_drop.load(Ordering::Relaxed) {
				return;
			}
			match fs::remove_dir_all(&self.data_dir) {
				Err(e) => println!("Failed to remove test store directory: {}", e),
				_ => {},
			}
		}
	}

	#[tokio::test]
	async fn pending_operations_keep_runtime_alive_after_store_drop() {
		async fn check_operation(
			operation: impl FnOnce(
				&SqliteStore,
				Arc<SqliteStoreInner>,
			) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send>>,
		) {
			let store = SqliteStore::new(random_storage_path(), None, None).unwrap();
			KVStore::write(&store, "test", "", "key", vec![42]).await.unwrap();
			let runtime_handle = store.internal_runtime.handle().clone();

			// Occupy both blocking threads so the operation cannot start before the store is
			// dropped. Channels make this deterministic without relying on scheduling delays.
			let mut blockers = Vec::new();
			let mut releases = Vec::new();
			for _ in 0..2 {
				let (started_tx, started_rx) = std::sync::mpsc::channel();
				let (release_tx, release_rx) = std::sync::mpsc::channel();
				blockers.push(store.internal_runtime.handle().spawn_blocking(move || {
					started_tx.send(()).unwrap();
					let _ = release_rx.recv();
				}));
				started_rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap();
				releases.push(release_tx);
			}

			let future = operation(&store, Arc::clone(&store.inner));
			drop(store);
			// A handle alone does not keep a runtime alive. Probe it while the operation is
			// still pending, since eagerly spawned blocking work can survive runtime shutdown.
			tokio::time::timeout(std::time::Duration::from_secs(5), runtime_handle.spawn(async {}))
				.await
				.unwrap()
				.expect("SQLite runtime shut down while an operation future was still outstanding");
			for release in releases {
				release.send(()).unwrap();
			}
			tokio::time::timeout(std::time::Duration::from_secs(5), future)
				.await
				.expect("SQLite operation did not complete after the store was dropped");
			for blocker in blockers {
				blocker.await.unwrap();
			}
			assert!(runtime_handle.spawn(async {}).await.unwrap_err().is_cancelled());
		}

		check_operation(|store, _| {
			let future = KVStore::read(store, "test", "", "key");
			Box::pin(async move {
				assert_eq!(future.await.expect("read was cancelled after store drop"), vec![42]);
			})
		})
		.await;
		check_operation(|store, inner| {
			let future = KVStore::write(store, "test", "", "key", vec![43]);
			Box::pin(async move {
				future.await.expect("write was cancelled after store drop");
				assert_eq!(inner.read_internal("test", "", "key").unwrap(), vec![43]);
			})
		})
		.await;
		check_operation(|store, inner| {
			let future = KVStore::remove(store, "test", "", "key", false);
			Box::pin(async move {
				future.await.expect("remove was cancelled after store drop");
				assert_eq!(
					inner.read_internal("test", "", "key").unwrap_err().kind(),
					io::ErrorKind::NotFound
				);
			})
		})
		.await;
		check_operation(|store, _| {
			let future = KVStore::list(store, "test", "");
			Box::pin(async move {
				assert_eq!(future.await.expect("list was cancelled after store drop"), vec!["key"]);
			})
		})
		.await;
		check_operation(|store, _| {
			let future = PaginatedKVStore::list_paginated(store, "test", "", None);
			Box::pin(async move {
				let page = future.await.expect("paginated list was cancelled after store drop");
				assert_eq!(page.keys, vec!["key"]);
				assert!(page.next_page_token.is_none());
			})
		})
		.await;
		check_operation(|store, _| {
			let future = MigratableKVStore::list_all_keys(store);
			Box::pin(async move {
				assert_eq!(
					future.await.expect("list_all_keys was cancelled after store drop"),
					vec![("test".to_string(), "".to_string(), "key".to_string())]
				);
			})
		})
		.await;
	}

	#[test]
	fn io_completes_with_a_saturated_caller_blocking_pool() {
		let runtime = tokio::runtime::Builder::new_multi_thread()
			.worker_threads(1)
			.max_blocking_threads(1)
			.enable_all()
			.build()
			.unwrap();
		let store = SqliteStore::new(random_storage_path(), None, None).unwrap();

		let result = runtime.block_on(async move {
			// This synchronous caller occupies the only blocking thread. SQLite must be able
			// to make progress without submitting its I/O to that same pool.
			tokio::task::spawn_blocking(move || {
				tokio::task::block_in_place(|| {
					tokio::runtime::Handle::current().block_on(async {
						// The async worker remains free to drive the timeout even if I/O deadlocks.
						tokio::time::timeout(std::time::Duration::from_secs(5), async {
							KVStore::write(&store, "test", "", "key", vec![42]).await.unwrap();
							assert_eq!(
								KVStore::read(&store, "test", "", "key").await.unwrap(),
								vec![42]
							);
							assert_eq!(
								KVStore::list(&store, "test", "").await.unwrap(),
								vec!["key"]
							);
							let page = PaginatedKVStore::list_paginated(&store, "test", "", None)
								.await
								.unwrap();
							assert_eq!(page.keys, vec!["key"]);
							assert_eq!(
								MigratableKVStore::list_all_keys(&store).await.unwrap(),
								vec![("test".to_string(), "".to_string(), "key".to_string())]
							);
							KVStore::remove(&store, "test", "", "key", false).await.unwrap();
							assert!(KVStore::list(&store, "test", "").await.unwrap().is_empty());
						})
						.await
					})
				})
			})
			.await
			.unwrap()
		});
		assert!(result.is_ok(), "SQLite I/O deadlocked on the caller's blocking pool");
	}

	#[cfg(unix)]
	#[test]
	fn creates_private_database_storage() {
		use std::os::unix::fs::PermissionsExt;

		let mut data_dir = random_storage_path();
		data_dir.push("creates_private_database_storage");
		let db_file_name = "test_db";
		let db_file_path = data_dir.join(db_file_name);
		let _store = SqliteStore::new(
			data_dir.clone(),
			Some(db_file_name.to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let dir_mode = data_dir.metadata().unwrap().permissions().mode();
		let file_mode = db_file_path.metadata().unwrap().permissions().mode();
		assert_eq!(dir_mode & 0o077, 0);
		assert_eq!(file_mode & 0o077, 0);
	}

	#[test]
	fn rejects_sqlite_pseudo_filenames() {
		for (data_dir, db_file_name) in [
			(random_storage_path(), ":memory:"),
			(random_storage_path(), "file:/tmp/node.db?mode=rwc"),
			(PathBuf::from("file:."), "test_db"),
		] {
			let result = SqliteStore::new(
				data_dir.clone(),
				Some(db_file_name.to_string()),
				Some("test_table".to_string()),
			);
			let error = match result {
				Ok(_) => panic!("SQLite pseudo-filename was accepted"),
				Err(e) => e,
			};

			assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
			assert!(!data_dir.exists());
		}
	}

	#[test]
	fn reclaims_lock_after_overlapping_cleanups() {
		let mut temp_path = random_storage_path();
		temp_path.push("reclaims_lock_after_overlapping_cleanups");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();
		let locking_key = store.build_locking_key("namespace", "", "key");

		// Two overlapping operations on the same key reach their final cleanup while both still hold
		// a reference.
		let (first_lock_ref, _) = store.get_new_version_and_lock_ref(locking_key.clone());
		let (second_lock_ref, _) = store.get_new_version_and_lock_ref(locking_key.clone());
		store.inner.clean_locks(first_lock_ref, locking_key.clone());
		store.inner.clean_locks(second_lock_ref, locking_key);

		assert!(store.inner.write_version_locks.lock().unwrap().is_empty());
	}

	#[test]
	fn new_writer_racing_cleanup_shares_live_lock() {
		let mut temp_path = random_storage_path();
		temp_path.push("new_writer_racing_cleanup_shares_live_lock");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();
		let locking_key = store.build_locking_key("namespace", "", "key");

		// A new writer takes its lock reference just before another write on the same key cleans up.
		let (finishing_lock_ref, finishing_version) =
			store.get_new_version_and_lock_ref(locking_key.clone());
		let (new_lock_ref, new_version) = store.get_new_version_and_lock_ref(locking_key.clone());
		store
			.inner
			.execute_locked_write(
				finishing_lock_ref,
				locking_key.clone(),
				finishing_version,
				|| Ok(()),
			)
			.unwrap();

		// The cleanup must keep the entry, so the new writer still holds the only lock for the key and
		// sees the version written before it.
		assert!(store
			.inner
			.write_version_locks
			.lock()
			.unwrap()
			.get(&locking_key)
			.is_some_and(|lock| Arc::ptr_eq(lock, &new_lock_ref)));
		assert_eq!(*new_lock_ref.lock().unwrap(), finishing_version);

		store
			.inner
			.execute_locked_write(new_lock_ref, locking_key, new_version, || Ok(()))
			.unwrap();
		assert!(store.inner.write_version_locks.lock().unwrap().is_empty());
	}

	#[tokio::test]
	async fn read_write_remove_list_persist() {
		let mut temp_path = random_storage_path();
		temp_path.push("read_write_remove_list_persist");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();
		do_read_write_remove_list_persist(&store).await;
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn test_sqlite_store() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store");
		let store_0 = SqliteStore::new(
			temp_path.clone(),
			Some("test_db_0".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();
		let store_1 = SqliteStore::new(
			temp_path,
			Some("test_db_1".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();
		do_test_store(&store_0, &store_1)
	}

	#[tokio::test]
	async fn test_sqlite_store_list_all_keys() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_list_all_keys");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		KVStore::write(&store, "ns_a", "sub_a", "key_a", vec![1u8]).await.unwrap();
		KVStore::write(&store, "ns_a", "sub_b", "key_b", vec![2u8]).await.unwrap();
		KVStore::write(&store, "ns_b", "", "key_c", vec![3u8]).await.unwrap();

		let mut keys = MigratableKVStore::list_all_keys(&store).await.unwrap();
		keys.sort();

		assert_eq!(
			keys,
			vec![
				("ns_a".to_string(), "sub_a".to_string(), "key_a".to_string()),
				("ns_a".to_string(), "sub_b".to_string(), "key_b".to_string()),
				("ns_b".to_string(), "".to_string(), "key_c".to_string()),
			]
		);
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_listing() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_listing");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let primary_namespace = "test_ns";
		let secondary_namespace = "test_sub";
		let num_entries = 225;

		for i in 0..num_entries {
			let key = format!("key_{:04}", i);
			let data = vec![i as u8; 32];
			KVStore::write(&store, primary_namespace, secondary_namespace, &key, data)
				.await
				.unwrap();
		}

		// Paginate through all entries and collect them
		let mut all_keys = Vec::new();
		let mut page_token = None;
		let mut page_count = 0;

		loop {
			let response = PaginatedKVStore::list_paginated(
				&store,
				primary_namespace,
				secondary_namespace,
				page_token,
			)
			.await
			.unwrap();

			all_keys.extend(response.keys.clone());
			page_count += 1;

			match response.next_page_token {
				Some(token) => page_token = Some(token),
				None => break,
			}
		}

		// Verify we got exactly the right number of entries
		assert_eq!(all_keys.len(), num_entries);

		// Verify correct number of pages (225 entries at 50 per page = 5 pages)
		assert_eq!(page_count, 5);

		// Verify no duplicates
		let mut unique_keys = all_keys.clone();
		unique_keys.sort();
		unique_keys.dedup();
		assert_eq!(unique_keys.len(), num_entries);

		// Verify ordering: newest first (highest sort_order first).
		// Since we wrote key_0000 first and key_0249 last, key_0249 should appear first
		// in the paginated results.
		assert_eq!(all_keys[0], format!("key_{:04}", num_entries - 1));
		assert_eq!(all_keys[num_entries - 1], "key_0000");
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_update_preserves_order() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_update");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let primary_namespace = "test_ns";
		let secondary_namespace = "test_sub";

		KVStore::write(&store, primary_namespace, secondary_namespace, "first", vec![1u8; 8])
			.await
			.unwrap();
		KVStore::write(&store, primary_namespace, secondary_namespace, "second", vec![2u8; 8])
			.await
			.unwrap();
		KVStore::write(&store, primary_namespace, secondary_namespace, "third", vec![3u8; 8])
			.await
			.unwrap();

		// Update the first entry
		KVStore::write(&store, primary_namespace, secondary_namespace, "first", vec![99u8; 8])
			.await
			.unwrap();

		// Paginated listing should still show "first" with its original creation order
		let response =
			PaginatedKVStore::list_paginated(&store, primary_namespace, secondary_namespace, None)
				.await
				.unwrap();

		// Newest first: third, second, first
		assert_eq!(response.keys, vec!["third", "second", "first"]);

		// Verify the updated value was persisted
		let data =
			KVStore::read(&store, primary_namespace, secondary_namespace, "first").await.unwrap();
		assert_eq!(data, vec![99u8; 8]);
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_empty_namespace() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_empty");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		// Paginating an empty or unknown namespace returns an empty result with no token.
		let response =
			PaginatedKVStore::list_paginated(&store, "nonexistent", "ns", None).await.unwrap();
		assert!(response.keys.is_empty());
		assert!(response.next_page_token.is_none());
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_namespace_isolation() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_isolation");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		KVStore::write(&store, "ns_a", "sub", "key_1", vec![1u8; 8]).await.unwrap();
		KVStore::write(&store, "ns_a", "sub", "key_2", vec![2u8; 8]).await.unwrap();
		KVStore::write(&store, "ns_b", "sub", "key_3", vec![3u8; 8]).await.unwrap();
		KVStore::write(&store, "ns_a", "other", "key_4", vec![4u8; 8]).await.unwrap();

		// ns_a/sub should only contain key_1 and key_2 (newest first).
		let response = PaginatedKVStore::list_paginated(&store, "ns_a", "sub", None).await.unwrap();
		assert_eq!(response.keys, vec!["key_2", "key_1"]);
		assert!(response.next_page_token.is_none());

		// ns_b/sub should only contain key_3.
		let response = PaginatedKVStore::list_paginated(&store, "ns_b", "sub", None).await.unwrap();
		assert_eq!(response.keys, vec!["key_3"]);

		// ns_a/other should only contain key_4.
		let response =
			PaginatedKVStore::list_paginated(&store, "ns_a", "other", None).await.unwrap();
		assert_eq!(response.keys, vec!["key_4"]);
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_removal() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_removal");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let ns = "test_ns";
		let sub = "test_sub";

		KVStore::write(&store, ns, sub, "a", vec![1u8; 8]).await.unwrap();
		KVStore::write(&store, ns, sub, "b", vec![2u8; 8]).await.unwrap();
		KVStore::write(&store, ns, sub, "c", vec![3u8; 8]).await.unwrap();

		KVStore::remove(&store, ns, sub, "b", false).await.unwrap();

		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys, vec!["c", "a"]);
		assert!(response.next_page_token.is_none());
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_exact_page_boundary() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_boundary");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let ns = "test_ns";
		let sub = "test_sub";

		// Write exactly PAGE_SIZE entries (50).
		for i in 0..PAGE_SIZE {
			let key = format!("key_{:04}", i);
			KVStore::write(&store, ns, sub, &key, vec![i as u8; 8]).await.unwrap();
		}

		// Exactly PAGE_SIZE entries: all returned in one page with no next-page token.
		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys.len(), PAGE_SIZE);
		assert!(response.next_page_token.is_none());

		// Add one more entry (PAGE_SIZE + 1 total). First page should now have a token.
		KVStore::write(&store, ns, sub, "key_extra", vec![0u8; 8]).await.unwrap();
		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys.len(), PAGE_SIZE);
		assert!(response.next_page_token.is_some());

		// Second page should have exactly 1 entry and no token.
		let response = PaginatedKVStore::list_paginated(&store, ns, sub, response.next_page_token)
			.await
			.unwrap();
		assert_eq!(response.keys.len(), 1);
		assert!(response.next_page_token.is_none());
	}

	#[tokio::test]
	async fn test_sqlite_store_paginated_fewer_than_page_size() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_paginated_few");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let ns = "test_ns";
		let sub = "test_sub";

		// Write fewer entries than PAGE_SIZE.
		for i in 0..5 {
			let key = format!("key_{}", i);
			KVStore::write(&store, ns, sub, &key, vec![i as u8; 8]).await.unwrap();
		}

		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys.len(), 5);
		// Fewer than PAGE_SIZE means no next page.
		assert!(response.next_page_token.is_none());
		// Newest first.
		assert_eq!(response.keys, vec!["key_4", "key_3", "key_2", "key_1", "key_0"]);
	}

	#[tokio::test]
	async fn test_sqlite_store_write_version_persists_across_restart() {
		let mut temp_path = random_storage_path();
		temp_path.push("test_sqlite_store_write_version_restart");

		let primary_namespace = "test_ns";
		let secondary_namespace = "test_sub";

		{
			let store = SqliteStore::new(
				temp_path.clone(),
				Some("test_db".to_string()),
				Some("test_table".to_string()),
			)
			.unwrap();

			KVStore::write(&store, primary_namespace, secondary_namespace, "key_a", vec![1u8; 8])
				.await
				.unwrap();
			KVStore::write(&store, primary_namespace, secondary_namespace, "key_b", vec![2u8; 8])
				.await
				.unwrap();

			// Don't drop/cleanup since we want to reopen
			std::mem::forget(store);
		}

		// Open a new store instance on the same database and write more
		{
			let store = SqliteStore::new(
				temp_path,
				Some("test_db".to_string()),
				Some("test_table".to_string()),
			)
			.unwrap();

			KVStore::write(&store, primary_namespace, secondary_namespace, "key_c", vec![3u8; 8])
				.await
				.unwrap();

			// Paginated listing should show newest first: key_c, key_b, key_a
			let response = PaginatedKVStore::list_paginated(
				&store,
				primary_namespace,
				secondary_namespace,
				None,
			)
			.await
			.unwrap();

			assert_eq!(response.keys, vec!["key_c", "key_b", "key_a"]);
		}
	}

	fn read_user_version(connection: &Connection) -> u16 {
		connection
			.query_row("SELECT user_version FROM pragma_user_version", [], |row| row.get(0))
			.unwrap()
	}

	#[tokio::test]
	async fn value_edge_cases_persist_as_blobs() {
		let mut temp_path = random_storage_path();
		temp_path.push("value_edge_cases_persist_as_blobs");
		let db_file_name = "test_db".to_string();
		let kv_table_name = "test_table".to_string();

		let ns = "test_ns";
		let sub = "test_sub";
		let values: Vec<(&str, Vec<u8>)> = vec![
			("empty", Vec::new()),
			("nul_bytes", vec![0u8; 64]),
			("all_bytes", (0..=u8::MAX).collect()),
			("large", (0..8 * 1024 * 1024).map(|i| (i % 251) as u8).collect()),
		];

		{
			let store = SqliteStore::new(
				temp_path.clone(),
				Some(db_file_name.clone()),
				Some(kv_table_name.clone()),
			)
			.unwrap();

			for (key, value) in &values {
				KVStore::write(&store, ns, sub, key, value.clone()).await.unwrap();
				assert_eq!(&KVStore::read(&store, ns, sub, key).await.unwrap(), value);
			}

			// Replacing a large value with a shorter one must not leave stale bytes behind.
			KVStore::write(&store, ns, sub, "shrunk", vec![7u8; 1024 * 1024]).await.unwrap();
			KVStore::write(&store, ns, sub, "shrunk", vec![8u8; 3]).await.unwrap();

			// Don't drop/cleanup since we want to reopen
			std::mem::forget(store);
		}

		{
			// Values of any length, including zero, need to be stored as BLOBs rather than as
			// NULL or TEXT, as they otherwise couldn't be read back.
			let connection = Connection::open(temp_path.join(&db_file_name)).unwrap();
			assert_eq!(read_user_version(&connection), SCHEMA_USER_VERSION);

			let sql = format!(
				"SELECT typeof(value), length(value) FROM {} WHERE key=:key;",
				kv_table_name
			);
			let mut stmt = connection.prepare_cached(&sql).unwrap();
			let expected = values.iter().map(|(key, value)| (*key, value.len()));
			for (key, expected_len) in expected.chain(std::iter::once(("shrunk", 3))) {
				let (value_type, len): (String, i64) = stmt
					.query_row(named_params! { ":key": key }, |row| Ok((row.get(0)?, row.get(1)?)))
					.unwrap();
				assert_eq!(value_type, "blob", "unexpected storage class for {}", key);
				assert_eq!(len as usize, expected_len, "unexpected length for {}", key);
			}
		}

		let store = SqliteStore::new(temp_path, Some(db_file_name), Some(kv_table_name)).unwrap();
		for (key, value) in &values {
			assert_eq!(&KVStore::read(&store, ns, sub, key).await.unwrap(), value);
		}
		assert_eq!(KVStore::read(&store, ns, sub, "shrunk").await.unwrap(), vec![8u8; 3]);

		let mut listed_keys = KVStore::list(&store, ns, sub).await.unwrap();
		listed_keys.sort();
		assert_eq!(listed_keys, vec!["all_bytes", "empty", "large", "nul_bytes", "shrunk"]);
	}

	#[tokio::test]
	async fn migrates_database_written_by_v0_7() {
		use ldk_node_070::io::sqlite_store::SqliteStore as OldSqliteStore;
		use ldk_node_070::lightning::util::persist::KVStoreSync as OldKVStoreSync;

		let mut temp_path = random_storage_path();
		temp_path.push("migrates_database_written_by_v0_7");
		let db_file_name = "test_db".to_string();
		let kv_table_name = "test_table".to_string();

		let ns = "test_ns";
		let sub = "test_sub";
		let values: Vec<(&str, Vec<u8>)> = vec![
			("key_0", vec![42u8; 32]),
			("key_2", (0..=u8::MAX).collect()),
			("key_1", Vec::new()),
			("key_3", (0..1024 * 1024).map(|i| (i % 251) as u8).collect()),
		];

		{
			let old_store = OldSqliteStore::new(
				temp_path.clone(),
				Some(db_file_name.clone()),
				Some(kv_table_name.clone()),
			)
			.unwrap();
			for (key, value) in &values {
				OldKVStoreSync::write(&old_store, ns, sub, key, value.clone()).unwrap();
			}
			OldKVStoreSync::write(&old_store, "other_ns", "", "other_key", vec![1u8; 8]).unwrap();
		}

		{
			let connection = Connection::open(temp_path.join(&db_file_name)).unwrap();
			assert_eq!(read_user_version(&connection), 2);
		}

		let store =
			SqliteStore::new(temp_path.clone(), Some(db_file_name.clone()), Some(kv_table_name))
				.unwrap();

		{
			let connection = Connection::open(temp_path.join(&db_file_name)).unwrap();
			assert_eq!(read_user_version(&connection), SCHEMA_USER_VERSION);
		}

		for (key, value) in &values {
			assert_eq!(&KVStore::read(&store, ns, sub, key).await.unwrap(), value);
		}
		assert_eq!(KVStore::read(&store, "other_ns", "", "other_key").await.unwrap(), vec![1u8; 8]);

		// Pre-existing entries are ordered by their insertion order, newest first.
		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys, vec!["key_3", "key_1", "key_2", "key_0"]);

		KVStore::write(&store, ns, sub, "key_new", vec![99u8; 8]).await.unwrap();
		KVStore::write(&store, ns, sub, "key_0", vec![43u8; 32]).await.unwrap();
		KVStore::remove(&store, ns, sub, "key_2", false).await.unwrap();
		let response = PaginatedKVStore::list_paginated(&store, ns, sub, None).await.unwrap();
		assert_eq!(response.keys, vec!["key_new", "key_3", "key_1", "key_0"]);
		assert_eq!(KVStore::read(&store, ns, sub, "key_0").await.unwrap(), vec![43u8; 32]);

		do_read_write_remove_list_persist(&store).await;
	}

	#[tokio::test(flavor = "multi_thread")]
	async fn write_waits_for_lock_held_by_other_connection() {
		use std::time::{Duration, Instant};

		let mut temp_path = random_storage_path();
		temp_path.push("write_waits_for_lock_held_by_other_connection");
		let db_file_name = "test_db".to_string();

		let store = SqliteStore::new(
			temp_path.clone(),
			Some(db_file_name.clone()),
			Some("test_table".to_string()),
		)
		.unwrap();
		KVStore::write(&store, "test_ns", "", "key_a", vec![1u8; 8]).await.unwrap();

		let competing_connection = Connection::open(temp_path.join(&db_file_name)).unwrap();
		competing_connection.execute_batch("BEGIN IMMEDIATE").unwrap();

		let hold_duration = Duration::from_millis(500);
		let start = Instant::now();
		let competing_thread = std::thread::spawn(move || {
			std::thread::sleep(hold_duration);
			competing_connection.execute_batch("COMMIT").unwrap();
		});

		// Rather than failing right away, the write needs to wait for the lock to be released.
		KVStore::write(&store, "test_ns", "", "key_b", vec![2u8; 8]).await.unwrap();
		assert!(start.elapsed() >= hold_duration);
		competing_thread.join().unwrap();

		assert_eq!(KVStore::read(&store, "test_ns", "", "key_a").await.unwrap(), vec![1u8; 8]);
		assert_eq!(KVStore::read(&store, "test_ns", "", "key_b").await.unwrap(), vec![2u8; 8]);
	}

	fn read_durability_pragmas(connection: &Connection) -> (String, i64) {
		let journal_mode: String = connection
			.pragma_query_value(Some(DatabaseName::Main), "journal_mode", |row| row.get(0))
			.unwrap();
		let synchronous: i64 = connection
			.pragma_query_value(Some(DatabaseName::Main), "synchronous", |row| row.get(0))
			.unwrap();
		(journal_mode, synchronous)
	}

	#[test]
	fn new_store_enables_wal_and_full_synchronous() {
		let mut temp_path = random_storage_path();
		temp_path.push("new_store_enables_wal_and_full_synchronous");
		let store = SqliteStore::new(
			temp_path,
			Some("test_db".to_string()),
			Some("test_table".to_string()),
		)
		.unwrap();

		let conn = store.inner.connection.lock().unwrap();
		let (journal_mode, synchronous) = read_durability_pragmas(&conn);
		assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
		assert_eq!(synchronous, REQUESTED_SYNCHRONOUS_CODE);
	}

	#[tokio::test]
	async fn existing_delete_mode_store_transitions_to_wal_and_full_synchronous() {
		let mut temp_path = random_storage_path();
		temp_path.push("existing_delete_mode_store_transitions_to_wal_and_full_synchronous");
		let db_file_name = "test_db".to_string();
		let kv_table_name = "test_table".to_string();
		fs::create_dir_all(&temp_path).unwrap();
		let db_file_path = temp_path.join(&db_file_name);

		{
			let conn = Connection::open(&db_file_path).unwrap();
			let mode: String = conn
				.pragma_update_and_check(
					Some(DatabaseName::Main),
					"journal_mode",
					"DELETE",
					|row| row.get(0),
				)
				.unwrap();
			assert_eq!(mode.to_ascii_lowercase(), "delete");
			conn.pragma_update(None, "user_version", SCHEMA_USER_VERSION).unwrap();
			conn.execute(
				&format!(
					"CREATE TABLE {} (
						primary_namespace TEXT NOT NULL,
						secondary_namespace TEXT DEFAULT \"\" NOT NULL,
						key TEXT NOT NULL CHECK (key <> ''),
						value BLOB,
						sort_order INTEGER NOT NULL DEFAULT 0,
						PRIMARY KEY ( primary_namespace, secondary_namespace, key )
					);",
					kv_table_name
				),
				[],
			)
			.unwrap();
			conn.execute(
				&format!(
					"INSERT INTO {} (primary_namespace, secondary_namespace, key, value, sort_order) \
					 VALUES ('ns', '', 'k', X'2A2B', 1);",
					kv_table_name
				),
				[],
			)
			.unwrap();
		}

		let store = SqliteStore::new(temp_path, Some(db_file_name), Some(kv_table_name)).unwrap();

		{
			let conn = store.inner.connection.lock().unwrap();
			let (journal_mode, synchronous) = read_durability_pragmas(&conn);
			assert_eq!(journal_mode.to_ascii_lowercase(), "wal");
			assert_eq!(synchronous, REQUESTED_SYNCHRONOUS_CODE);
		}
		assert_eq!(KVStore::read(&store, "ns", "", "k").await.unwrap(), vec![0x2a, 0x2b]);

		KVStore::write(&store, "ns", "", "k2", vec![0x3c]).await.unwrap();
		let wal_path = PathBuf::from(format!("{}-wal", db_file_path.display()));
		assert!(wal_path.exists(), "expected WAL sidecar at {}", wal_path.display());

		let second_conn = Connection::open(&db_file_path).unwrap();
		let persisted_mode: String = second_conn
			.pragma_query_value(Some(DatabaseName::Main), "journal_mode", |row| row.get(0))
			.unwrap();
		assert_eq!(persisted_mode.to_ascii_lowercase(), "wal");
	}

	#[test]
	fn configure_durability_refuses_in_memory_journal_mode_fallback() {
		let conn = Connection::open_in_memory().unwrap();
		let err = configure_durability(&conn).unwrap_err();
		let mismatch = err
			.get_ref()
			.and_then(|source| source.downcast_ref::<DurabilityModeError>())
			.expect("expected DurabilityModeError");
		assert_eq!(
			mismatch,
			&DurabilityModeError::JournalModeMismatch {
				requested: "wal",
				effective: "memory".to_string(),
			}
		);
		let displayed = mismatch.to_string();
		assert!(displayed.contains("\"wal\""), "unexpected display: {}", displayed);
		assert!(displayed.contains("\"memory\""), "unexpected display: {}", displayed);
	}

	#[cfg(unix)]
	#[test]
	fn configure_durability_refuses_vfs_without_wal_support() {
		let mut temp_path = random_storage_path();
		temp_path.push("configure_durability_refuses_vfs_without_wal_support");
		fs::create_dir_all(&temp_path).unwrap();
		let db_file_path = temp_path.join("test_db");
		let uri = format!("file:{}?vfs=unix-none", db_file_path.display());
		let conn = Connection::open(&uri).unwrap();
		let err = configure_durability(&conn).unwrap_err();
		drop(conn);
		let _ = fs::remove_dir_all(&temp_path);

		let mismatch = err
			.get_ref()
			.and_then(|source| source.downcast_ref::<DurabilityModeError>())
			.expect("expected DurabilityModeError");
		assert_eq!(
			mismatch,
			&DurabilityModeError::JournalModeMismatch {
				requested: "wal",
				effective: "delete".to_string(),
			}
		);
	}

	#[test]
	fn verify_synchronous_refuses_mismatch() {
		assert_eq!(verify_synchronous_code(REQUESTED_SYNCHRONOUS_CODE), Ok(()));
		let err = verify_synchronous_code(1).unwrap_err();
		assert_eq!(
			err,
			DurabilityModeError::SynchronousMismatch {
				requested: "FULL",
				requested_code: 2,
				effective_code: 1,
			}
		);
		let displayed = err.to_string();
		assert!(displayed.contains("FULL (2)"), "unexpected display: {}", displayed);
		assert!(displayed.contains("NORMAL (1)"), "unexpected display: {}", displayed);
	}
}

#[cfg(test)]
mod lazy_removal_tests {
	use std::path::Path;
	use std::sync::mpsc;
	use std::time::{Duration, Instant};

	use lightning::ln::functional_test_utils::{
		create_announced_chan_between_nodes, create_chanmon_cfgs, create_network, create_node_cfgs,
		create_node_chanmgrs, send_payment,
	};
	use lightning::util::persist::{
		KVStoreSync, MonitorUpdatingPersister, CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
	};
	use lightning::util::test_utils::TestChainMonitor;

	use super::*;
	use crate::io::test_utils::random_storage_path;
	use crate::logger::{LogRecord, LogWriter};

	const DEADLINE: Duration = Duration::from_secs(10);

	fn new_store() -> SqliteStore {
		SqliteStore::new(random_storage_path(), None, None).unwrap()
	}

	/// Awaits a store call that must not wait for a batch.
	async fn promptly<T>(call: impl Future<Output = io::Result<T>>) -> T {
		let result = tokio::time::timeout(DEADLINE, call).await;
		result.expect("the call waited for a batch").unwrap()
	}

	async fn write(store: &SqliteStore, key: &str, value: u8) {
		promptly(KVStore::write(store, "test", "", key, vec![value])).await
	}

	async fn remove_lazily(store: &SqliteStore, key: &str) {
		promptly(KVStore::remove(store, "test", "", key, true)).await
	}

	fn read(inner: &SqliteStoreInner, key: &str) -> Option<u8> {
		match inner.read_internal("test", "", key) {
			Ok(value) => Some(value[0]),
			Err(e) if e.kind() == io::ErrorKind::NotFound => None,
			Err(e) => panic!("failed to read {key}: {e}"),
		}
	}

	fn wait_until(what: &str, condition: impl Fn() -> bool) {
		let deadline = Instant::now() + DEADLINE;
		while !condition() {
			assert!(Instant::now() < deadline, "timed out waiting until {what}");
			std::thread::sleep(Duration::from_millis(1));
		}
	}

	/// Waits for the last batch, and checks that no key's lock is left behind.
	fn wait_until_idle(inner: &SqliteStoreInner) {
		wait_until("no batch is left", || inner.lazy_removals.lock().unwrap().is_none());
		assert_eq!(inner.write_version_locks.lock().unwrap().len(), 0);
	}

	/// Keeps threads of the store busy until dropped. With both busy, nothing it is asked for can start.
	struct BusyThreads(#[allow(dead_code)] Vec<mpsc::Sender<()>>);

	impl BusyThreads {
		fn new(store: &SqliteStore) -> Self {
			Self::some(store, 2)
		}

		fn some(store: &SqliteStore, threads: usize) -> Self {
			let (started_tx, started_rx) = mpsc::channel();
			let releases = (0..threads).map(|_| {
				let started_tx = started_tx.clone();
				let (release_tx, release_rx) = mpsc::channel::<()>();
				store.internal_runtime.handle().spawn_blocking(move || {
					started_tx.send(()).unwrap();
					let _ = release_rx.recv();
				});
				started_rx.recv_timeout(DEADLINE).unwrap();
				release_tx
			});
			Self(releases.collect())
		}
	}

	/// Stops a batch that removes `held` halfway through taking its locks, until the sender is dropped.
	async fn start_stuck_batch(store: &SqliteStore, others: &[&str]) -> mpsc::Sender<()> {
		let held = store.inner.get_inner_lock_ref(store.build_locking_key("test", "", "held"));
		let (locked_tx, locked_rx) = mpsc::channel();
		let (release_tx, release_rx) = mpsc::channel::<()>();
		std::thread::spawn(move || {
			let guard = held.lock().unwrap();
			locked_tx.send(()).unwrap();
			let _ = release_rx.recv();
			drop(guard);
		});
		locked_rx.recv_timeout(DEADLINE).unwrap();

		let threads = BusyThreads::new(store);
		remove_lazily(store, "held").await;
		for key in others {
			remove_lazily(store, key).await;
		}
		drop(threads);
		wait_until("the batch has started", || {
			store.inner.lazy_removals.lock().unwrap().as_ref().is_some_and(HashMap::is_empty)
		});
		release_tx
	}

	/// The offsets in the write-ahead log at which its commits end.
	/// See https://www.sqlite.org/fileformat2.html#the_write_ahead_log.
	fn commit_ends(wal: &[u8]) -> Vec<usize> {
		let u32_at =
			|offset: usize| u32::from_be_bytes(wal[offset..offset + 4].try_into().unwrap());
		let frame_len = 24 + u32_at(8) as usize;
		let frames = (32..wal.len()).step_by(frame_len);
		// Only the last frame of a commit has the size of the database after it.
		frames.filter(|frame| u32_at(frame + 4) != 0).map(|frame| frame + frame_len).collect()
	}

	fn read_wal(data_dir: &Path) -> Vec<u8> {
		fs::read(data_dir.join(format!("{DEFAULT_SQLITE_DB_FILE_NAME}-wal"))).unwrap()
	}

	#[derive(Default)]
	struct CollectingLogger(Mutex<Vec<String>>);

	fn new_logged_store() -> (SqliteStore, Arc<CollectingLogger>) {
		let logs = Arc::new(CollectingLogger::default());
		let writer = Arc::clone(&logs) as Arc<dyn LogWriter>;
		(new_store().with_logger(Arc::new(Logger::new_custom_writer(writer))), logs)
	}

	/// Waits for the next line, and returns all so far.
	fn wait_for_logs(logs: &CollectingLogger, count: usize) -> Vec<String> {
		wait_until("the batch is logged", || logs.0.lock().unwrap().len() >= count);
		logs.0.lock().unwrap().clone()
	}

	impl LogWriter for CollectingLogger {
		fn log(&self, record: LogRecord) {
			self.0.lock().unwrap().push(format!("{} {}", record.level, record.args));
		}
	}

	#[tokio::test]
	async fn waiting_removals_run_in_one_commit_without_the_caller() {
		let store = new_store();
		let keys = (0..101).map(|i| format!("key_{i}")).collect::<Vec<_>>();
		for key in &keys {
			write(&store, key, 1).await;
		}
		let commits_before = commit_ends(&read_wal(&store.get_data_dir())).len();

		let threads = BusyThreads::new(&store);
		for key in &keys {
			remove_lazily(&store, key).await;
		}
		assert_eq!(store.inner.list_internal("test", "").unwrap().len(), 101);
		drop(threads);

		wait_until_idle(&store.inner);
		assert_eq!(store.inner.list_internal("test", "").unwrap(), Vec::<String>::new());
		assert_eq!(commit_ends(&read_wal(&store.get_data_dir())).len(), commits_before + 1);
	}

	#[tokio::test]
	async fn a_write_after_a_waiting_removal_survives() {
		let store = new_store();
		write(&store, "key", 1).await;

		let threads = BusyThreads::new(&store);
		remove_lazily(&store, "key").await;
		let locking_key = store.build_locking_key("test", "", "key");
		let (lock_ref, version) = store.get_new_version_and_lock_ref(locking_key.clone());
		store
			.inner
			.write_internal(lock_ref, locking_key, version, "test", "", "key", vec![2])
			.unwrap();
		drop(threads);

		wait_until_idle(&store.inner);
		assert_eq!(read(&store.inner, "key"), Some(2));
	}

	#[tokio::test]
	async fn writes_during_a_batch_survive() {
		let store = new_store();
		// The batch takes its locks in no fixed order, so it has some of these when it gets stuck.
		let keys = (0..20).map(|i| format!("key_{i}")).collect::<Vec<_>>();
		for key in &keys {
			write(&store, key, 1).await;
		}

		let others = keys.iter().map(String::as_str).collect::<Vec<_>>();
		let batch = start_stuck_batch(&store, &others).await;
		let writes = keys
			.iter()
			.map(|key| KVStore::write(&store, "test", "", key, vec![2]))
			.collect::<Vec<_>>();
		// Gives the writes the time to land now if the batch does not keep them out.
		tokio::time::sleep(Duration::from_millis(100)).await;
		drop(batch);
		for write in writes {
			promptly(write).await;
		}

		wait_until_idle(&store.inner);
		for key in &keys {
			assert_eq!(read(&store.inner, key), Some(2), "{key}");
		}
	}

	#[tokio::test]
	async fn a_write_issued_before_a_removal_does_not_come_back() {
		let store = new_store();
		write(&store, "key", 1).await;

		let locking_key = store.build_locking_key("test", "", "key");
		let (lock_ref, version) = store.get_new_version_and_lock_ref(locking_key.clone());
		remove_lazily(&store, "key").await;
		wait_until("the batch has run", || store.inner.lazy_removals.lock().unwrap().is_none());
		store
			.inner
			.write_internal(lock_ref, locking_key, version, "test", "", "key", vec![2])
			.unwrap();

		assert_eq!(read(&store.inner, "key"), None);
		wait_until_idle(&store.inner);
	}

	#[tokio::test]
	async fn the_last_of_two_waiting_removals_of_a_key_counts() {
		let store = new_store();
		write(&store, "key", 1).await;

		let threads = BusyThreads::new(&store);
		remove_lazily(&store, "key").await;
		let rewrite = KVStore::write(&store, "test", "", "key", vec![2]);
		remove_lazily(&store, "key").await;
		drop(threads);
		promptly(rewrite).await;

		wait_until_idle(&store.inner);
		assert_eq!(read(&store.inner, "key"), None);
	}

	#[tokio::test]
	async fn nothing_else_waits_for_a_batch_that_waits_for_a_lock() {
		let store = new_store();
		for key in ["held", "removed", "removed_later"] {
			write(&store, key, 1).await;
		}

		let batch = start_stuck_batch(&store, &[]).await;
		write(&store, "other", 2).await;
		assert_eq!(promptly(KVStore::read(&store, "test", "", "other")).await, vec![2]);
		remove_lazily(&store, "removed_later").await;
		promptly(KVStore::remove(&store, "test", "", "removed", false)).await;
		assert_eq!(
			read(&store.inner, "removed"),
			None,
			"a removal that is not lazy is done when it returns"
		);
		assert_eq!(read(&store.inner, "removed_later"), Some(1));
		drop(batch);

		wait_until_idle(&store.inner);
		assert_eq!(read(&store.inner, "held"), None);
		assert_eq!(read(&store.inner, "removed_later"), None);
	}

	#[tokio::test]
	async fn a_failed_batch_removes_nothing_and_is_logged() {
		let (store, logs) = new_logged_store();
		let keys = (0..101).map(|i| format!("key_{i}")).collect::<Vec<_>>();
		for key in &keys {
			write(&store, key, 1).await;
		}
		let run_sql =
			|sql: &str| store.inner.connection.lock().unwrap().execute_batch(sql).unwrap();
		run_sql(&format!(
			"CREATE TRIGGER refuse BEFORE DELETE ON {DEFAULT_KV_TABLE_NAME} WHEN OLD.key = 'key_50' \
			 BEGIN SELECT RAISE(ABORT, 'refused'); END;"
		));

		let remove_all = || async {
			let _threads = BusyThreads::new(&store);
			for key in &keys {
				remove_lazily(&store, key).await;
			}
		};
		let locking_key = store.build_locking_key("test", "", "key_1");
		let (lock_ref, version) = store.get_new_version_and_lock_ref(locking_key.clone());
		remove_all().await;
		wait_until("the batch has run", || store.inner.lazy_removals.lock().unwrap().is_none());
		// The batch did nothing, so a write issued before it must not count as overtaken.
		store
			.inner
			.write_internal(lock_ref, locking_key, version, "test", "", "key_1", vec![2])
			.unwrap();
		assert_eq!(read(&store.inner, "key_1"), Some(2));
		wait_until_idle(&store.inner);
		assert_eq!(store.inner.list_internal("test", "").unwrap().len(), 101);
		let lines = wait_for_logs(&logs, 1);
		assert_eq!(lines.len(), 1, "{lines:?}");
		assert!(
			lines[0].starts_with("ERROR Gave up on 101 lazy removals")
				&& lines[0].contains("Failed to delete key test//key_50: refused"),
			"{lines:?}"
		);

		// Another connection sees a write only once it is committed.
		write(&store, "key_0", 2).await;
		let other_connection =
			Connection::open(store.get_data_dir().join(DEFAULT_SQLITE_DB_FILE_NAME)).unwrap();
		let sql = format!("SELECT value FROM {DEFAULT_KV_TABLE_NAME} WHERE key = 'key_0'");
		let value: Vec<u8> = other_connection.query_row(&sql, [], |row| row.get(0)).unwrap();
		assert_eq!(value, vec![2]);

		run_sql("DROP TRIGGER refuse");
		remove_all().await;
		wait_until_idle(&store.inner);
		assert_eq!(store.inner.list_internal("test", "").unwrap(), Vec::<String>::new());
		assert_eq!(logs.0.lock().unwrap().len(), 1);
	}

	#[tokio::test]
	async fn dropping_the_store_drops_waiting_removals_but_no_write() {
		let store = new_store();
		write(&store, "removed", 1).await;
		write(&store, "rewritten", 1).await;

		let inner = Arc::clone(&store.inner);
		let threads = BusyThreads::new(&store);
		remove_lazily(&store, "removed").await;
		remove_lazily(&store, "rewritten").await;
		let new_write = KVStore::write(&store, "test", "", "new", vec![2]);
		let rewrite = KVStore::write(&store, "test", "", "rewritten", vec![2]);
		drop(store);
		drop(threads);

		promptly(new_write).await;
		promptly(rewrite).await;
		assert_eq!(read(&inner, "new"), Some(2));
		assert_eq!(read(&inner, "rewritten"), Some(2));
		assert_eq!(read(&inner, "removed"), Some(1));
	}

	#[tokio::test]
	async fn a_dropped_store_removes_nothing_the_next_one_wrote() {
		let (store, logs) = new_logged_store();
		write(&store, "key", 1).await;
		let inner = Arc::clone(&store.inner);
		let batch = start_stuck_batch(&store, &["key"]).await;
		let data_dir = store.get_data_dir();
		drop(store);

		let next_store = SqliteStore::new(data_dir, None, None).unwrap();
		write(&next_store, "key", 2).await;
		drop(batch);

		wait_until_idle(&inner);
		assert_eq!(read(&next_store.inner, "key"), Some(2));
		assert_eq!(wait_for_logs(&logs, 1), ["DEBUG Dropped 2 lazy removals with the store"]);
	}

	#[tokio::test]
	async fn the_next_batch_queues_behind_waiting_operations() {
		let store = new_store();
		write(&store, "key", 1).await;

		let batch = start_stuck_batch(&store, &[]).await;
		let other_thread = BusyThreads::some(&store, 1);
		let inner = Arc::clone(&store.inner);
		let waiting = store.internal_runtime.handle().spawn_blocking(move || read(&inner, "key"));
		remove_lazily(&store, "key").await;
		drop(batch);

		let found = tokio::time::timeout(DEADLINE, waiting).await.unwrap().unwrap();
		assert_eq!(found, Some(1), "the next batch ran first");
		wait_until_idle(&store.inner);
		assert_eq!(read(&store.inner, "key"), None);
		drop(other_thread);
	}

	#[tokio::test]
	async fn a_batch_that_panics_is_logged_and_the_next_one_runs() {
		let (store, logs) = new_logged_store();
		write(&store, "key", 1).await;
		let locking_key = store.build_locking_key("test", "", "poisoned");
		let poisoned = store.inner.get_inner_lock_ref(locking_key);
		let guard_of = Arc::clone(&poisoned);
		std::thread::spawn(move || {
			let _guard = guard_of.lock().unwrap();
			panic!("poisons the lock");
		})
		.join()
		.unwrap_err();

		remove_lazily(&store, "poisoned").await;
		let lines = wait_for_logs(&logs, 1);
		assert!(
			lines[0].starts_with("ERROR A batch of 1 lazy removals panicked: lock: PoisonError"),
			"{lines:?}"
		);

		remove_lazily(&store, "key").await;
		wait_until("the next batch has run", || read(&store.inner, "key").is_none());
	}

	#[tokio::test]
	async fn nothing_is_written_into_a_transaction_a_batch_left_open() {
		let (store, logs) = new_logged_store();
		write(&store, "key", 1).await;
		// Stands in for a failed ROLLBACK, which cannot be forced through sqlite-thin.
		store.inner.connection.lock().unwrap().execute_batch("BEGIN").unwrap();

		remove_lazily(&store, "key").await;
		let lines = wait_for_logs(&logs, 1);
		assert!(
			lines[0]
				.starts_with("ERROR A batch of 1 lazy removals panicked: Transaction left open")
				&& lines[0].contains("Failed to start transaction"),
			"{lines:?}"
		);
		let write = KVStore::write(&store, "test", "", "other", vec![2]);
		let error = tokio::time::timeout(DEADLINE, write).await.unwrap().unwrap_err();
		assert!(error.to_string().contains("panicked"), "{error}");
	}

	#[test]
	fn dropping_the_store_waits_for_a_batch_that_has_the_connection() {
		let store = new_store();
		let inner = Arc::clone(&store.inner);
		let connection = inner.connection.lock().unwrap();
		let (dropped_tx, dropped_rx) = mpsc::channel();
		std::thread::spawn(move || {
			drop(store);
			dropped_tx.send(()).unwrap();
		});
		assert_eq!(
			dropped_rx.recv_timeout(Duration::from_millis(100)),
			Err(mpsc::RecvTimeoutError::Timeout)
		);
		drop(connection);
		dropped_rx.recv_timeout(DEADLINE).unwrap();
	}

	#[tokio::test]
	async fn dropping_the_store_checkpoints_wal_while_a_lazy_batch_is_in_flight() {
		let store = new_store();
		store.keep_data_dir_on_drop();
		let data_dir = store.get_data_dir();
		let _cleanup = TempDirGuard(data_dir.clone());
		write(&store, "key", 1).await;

		let db_path = data_dir.join(DEFAULT_SQLITE_DB_FILE_NAME);
		let wal_path = data_dir.join(format!("{DEFAULT_SQLITE_DB_FILE_NAME}-wal"));
		let shm_path = data_dir.join(format!("{DEFAULT_SQLITE_DB_FILE_NAME}-shm"));
		assert!(db_path.exists());
		assert!(wal_path.exists());
		assert!(shm_path.exists());

		let batch = start_stuck_batch(&store, &["key"]).await;
		let lazy_removals = Arc::clone(&store.inner.lazy_removals);
		let conn_weak = Arc::downgrade(&store.inner.connection);
		drop(store);

		assert_eq!(conn_weak.strong_count(), 0);
		assert!(db_path.exists());
		assert!(!wal_path.exists());
		assert!(!shm_path.exists());

		drop(batch);
		wait_until("the stuck batch exits", || lazy_removals.lock().unwrap().is_none());
	}

	#[tokio::test]
	async fn dropping_the_store_waits_for_lazy_batch_in_transaction_before_closing_wal() {
		let store = new_store();
		store.keep_data_dir_on_drop();
		let data_dir = store.get_data_dir();
		let _cleanup = TempDirGuard(data_dir.clone());
		write(&store, "key", 1).await;

		let db_path = data_dir.join(DEFAULT_SQLITE_DB_FILE_NAME);
		let wal_path = data_dir.join(format!("{DEFAULT_SQLITE_DB_FILE_NAME}-wal"));
		let shm_path = data_dir.join(format!("{DEFAULT_SQLITE_DB_FILE_NAME}-shm"));
		assert!(wal_path.exists());
		assert!(shm_path.exists());

		let competing_connection = Connection::open(&db_path).unwrap();
		competing_connection.execute_batch("BEGIN IMMEDIATE").unwrap();

		remove_lazily(&store, "key").await;
		wait_until("the lazy batch holds the gate and connection", || {
			store.inner.lazy_connection_gate.try_lock().is_err()
				&& store.inner.connection.try_lock().is_err()
		});
		assert_eq!(Arc::strong_count(&store.inner.connection), 2);

		let conn_weak = Arc::downgrade(&store.inner.connection);
		let (dropped_tx, dropped_rx) = mpsc::channel();
		std::thread::spawn(move || {
			drop(store);
			dropped_tx.send(()).unwrap();
		});
		assert_eq!(
			dropped_rx.recv_timeout(Duration::from_millis(100)),
			Err(mpsc::RecvTimeoutError::Timeout)
		);

		drop(competing_connection);
		dropped_rx.recv_timeout(DEADLINE).unwrap();

		assert_eq!(conn_weak.strong_count(), 0);
		assert!(db_path.exists());
		assert!(!wal_path.exists());
		assert!(!shm_path.exists());
	}

	/// Lets LDK's synchronous persister use the store.
	struct Blocking(SqliteStore);

	impl Blocking {
		fn wait_for<T>(&self, call: impl Future<Output = T>) -> T {
			self.0.internal_runtime.handle().block_on(call)
		}
	}

	impl KVStoreSync for Blocking {
		fn read(&self, primary: &str, secondary: &str, key: &str) -> io::Result<Vec<u8>> {
			self.wait_for(KVStore::read(&self.0, primary, secondary, key))
		}
		fn write(&self, primary: &str, secondary: &str, key: &str, buf: Vec<u8>) -> io::Result<()> {
			self.wait_for(KVStore::write(&self.0, primary, secondary, key, buf))
		}
		fn remove(&self, primary: &str, secondary: &str, key: &str, lazy: bool) -> io::Result<()> {
			self.wait_for(KVStore::remove(&self.0, primary, secondary, key, lazy))
		}
		fn list(&self, primary: &str, secondary: &str) -> io::Result<Vec<String>> {
			self.wait_for(KVStore::list(&self.0, primary, secondary))
		}
	}

	/// Opens the store as a crash would leave it at every commit and in the middle of each.
	#[test]
	fn a_crash_at_any_point_leaves_the_latest_monitor() {
		const MAX_PENDING_UPDATES: u64 = 10;
		const UPDATES: u64 = 15;

		let chanmon_cfgs = create_chanmon_cfgs(2);
		let blocking = Arc::new(Blocking(new_store()));
		let store = &blocking.0;
		// Has the log keep every commit.
		let sql = "PRAGMA wal_autocheckpoint=0";
		store.inner.connection.lock().unwrap().query_row(sql, [], |_| Ok(())).unwrap();
		let new_persister = |store: &Arc<Blocking>| {
			MonitorUpdatingPersister::new(
				Arc::clone(store),
				&chanmon_cfgs[0].logger,
				MAX_PENDING_UPDATES,
				&chanmon_cfgs[0].keys_manager,
				&chanmon_cfgs[0].keys_manager,
				&chanmon_cfgs[0].tx_broadcaster,
				&chanmon_cfgs[0].fee_estimator,
			)
		};
		let persister = new_persister(&blocking);
		let mut node_cfgs = create_node_cfgs(2, &chanmon_cfgs);
		node_cfgs[0].chain_monitor = TestChainMonitor::new(
			Some(&chanmon_cfgs[0].chain_source),
			&chanmon_cfgs[0].tx_broadcaster,
			&chanmon_cfgs[0].logger,
			&chanmon_cfgs[0].fee_estimator,
			&persister,
			&chanmon_cfgs[0].keys_manager,
		);
		let node_chanmgrs = create_node_chanmgrs(2, &node_cfgs, &[None, None]);
		let nodes = create_network(2, &node_cfgs, &node_chanmgrs);
		create_announced_chan_between_nodes(&nodes, 0, 1);
		for _ in 0..3 {
			send_payment(&nodes[0], &[&nodes[1]], 1_000_000);
		}
		wait_until_idle(&store.inner);

		let data_dir = store.get_data_dir();
		let database = fs::read(data_dir.join(DEFAULT_SQLITE_DB_FILE_NAME)).unwrap();
		let wal = read_wal(&data_dir);
		let commits = commit_ends(&wal);
		let crashes = commits
			.windows(2)
			.flat_map(|ends| [(ends[0] + ends[1]) / 2, ends[1]])
			.collect::<Vec<_>>();
		// The update that each crash leaves the monitor at, with the number of stale updates beside it.
		let mut found = Vec::new();
		for crash in crashes {
			let crashed_dir = random_storage_path();
			fs::create_dir_all(&crashed_dir).unwrap();
			fs::write(crashed_dir.join(DEFAULT_SQLITE_DB_FILE_NAME), &database).unwrap();
			let wal_name = format!("{DEFAULT_SQLITE_DB_FILE_NAME}-wal");
			fs::write(crashed_dir.join(wal_name), &wal[..crash]).unwrap();

			let crashed = Arc::new(Blocking(SqliteStore::new(crashed_dir, None, None).unwrap()));
			let monitors =
				new_persister(&crashed).read_all_channel_monitors_with_updates().unwrap();
			let Some((_, monitor)) = monitors.first() else {
				assert!(found.is_empty(), "the monitor is gone after {found:?}");
				continue;
			};
			let latest_update = monitor.get_latest_update_id();
			let updates = crashed
				.list(
					CHANNEL_MONITOR_UPDATE_PERSISTENCE_PRIMARY_NAMESPACE,
					&monitor.persistence_key().to_string(),
				)
				.unwrap();
			let needed = latest_update % MAX_PENDING_UPDATES;
			found.push((latest_update, updates.len() as u64 - needed));
		}

		assert!(found.is_sorted_by_key(|(latest_update, _)| latest_update), "{found:?}");
		// The full monitor is there before any update it replaces goes.
		assert!(found.contains(&(MAX_PENDING_UPDATES, MAX_PENDING_UPDATES - 1)), "{found:?}");
		assert_eq!(found.last(), Some(&(UPDATES, 0)), "{found:?}");
	}
}

#[cfg(ldk_bench)]
/// Benches
pub mod bench {
	use criterion::Criterion;

	/// Bench!
	pub fn bench_sends(bench: &mut Criterion) {
		let store_a = super::SqliteStore::new("bench_sqlite_store_a".into(), None, None).unwrap();
		let store_b = super::SqliteStore::new("bench_sqlite_store_b".into(), None, None).unwrap();
		lightning::ln::channelmanager::bench::bench_two_sends(
			bench,
			"bench_sqlite_persisted_sends",
			store_a,
			store_b,
		);
	}
}
