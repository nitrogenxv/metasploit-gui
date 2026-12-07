# msf-rpc method table

All methods live on `MsfClient<T: RpcTransport>` and are `async`. The token is added automatically
(lazy login, one re-auth retry on "Invalid Authentication Token"). Errors: `RpcError`.
Console ids are strings; session and job ids are `u32` and sent as msgpack ints.

| RPC method | Rust fn | Response type |
|---|---|---|
| auth.login | `login()` | `()` (token stored) |
| auth.logout | `logout()` | `()` |
| core.version | `core_version()` | `CoreVersion` |
| db.status | `db_status()` | `DbStatus` |
| db.workspaces | `db_workspaces()` | `Vec<Workspace>` |
| db.hosts | `db_hosts(ws)` | `Vec<Host>` |
| db.services | `db_services(ws)` | `Vec<Service>` |
| db.vulns | `db_vulns(ws)` | `Vec<Vuln>` |
| db.loots | `db_loots(ws)` | `Vec<Loot>` |
| module.exploits/auxiliary/post/payloads/encoders/nops/evasion | `module_list(ModuleType)` | `Vec<String>` |
| module.search | `module_search(q)` | `Vec<ModuleSearchHit>` (array or map form) |
| module.info | `module_info(type, name)` | `ModuleInfo` |
| module.options | `module_options(type, name)` | `Vec<ModuleOption>` (wire order) |
| module.compatible_payloads | `module_compatible_payloads(exploit)` | `Vec<String>` |
| module.execute | `module_execute(type, name, &ModuleOpts)` | `ExecuteResult` (`payload` for generation) |
| module.check | `module_check(type, name, &ModuleOpts)` | `ExecuteResult` |
| console.create | `console_create()` | `Console` |
| console.list | `console_list()` | `Vec<Console>` |
| console.read | `console_read(id)` | `ConsoleRead` |
| console.write | `console_write(id, data)` | `i64` (bytes written) |
| console.destroy | `console_destroy(id)` | `()` |
| session.list | `session_list()` | `Vec<Session>` |
| session.shell_read | `session_shell_read(id, ptr)` | `ShellRead` |
| session.shell_write | `session_shell_write(id, data)` | `i64` (write_count) |
| session.meterpreter_write | `session_meterpreter_write(id, data)` | `()` |
| session.meterpreter_read | `session_meterpreter_read(id)` | `String` |
| session.meterpreter_run_single | `session_meterpreter_run_single(id, cmd)` | `()` |
| session.stop | `session_stop(id)` | `()` |
| job.list | `job_list()` | `Vec<JobEntry>` |
| job.info | `job_info(id)` | `JobInfo` |
| job.stop | `job_stop(id)` | `()` |

Transport: `HttpTransport::new(base, TlsPolicy, timeout)`; `fetch_server_fingerprint(host, port)` for
trust-on-first-use. `testing::FakeTransport` (feature `testing`) for downstream tests.
