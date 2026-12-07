# msfrpcd wire dialect (PROVISIONAL, verify against a real msfrpcd when available)

Shared by `msf-rpc` (client) and `mock-msfrpcd` (server). Both must follow this file. If you find it wrong or incomplete, note it in your final report; do not silently diverge.

## Transport
- `POST /api/` (HTTP, or HTTPS with the daemon's self-signed cert). Header `Content-Type: binary/message-pack`. Body = one MessagePack **array**.
- Unauthenticated call: `["auth.login", user, pass]`.
- Authenticated call: `[method, token, arg1, arg2, ...]`.
- Response body = one MessagePack **map**, string keys.

## Strings
Real msfrpcd (Ruby) often encodes strings as MessagePack **bin** (bytes), not str, in both keys and values. Decoders MUST accept str or bin for keys and string values (decode bytes as UTF-8, lossy). The mock should randomly use bin for some values so this is exercised.

## Auth
- `auth.login` success: `{"result": "success", "token": "<random>"}`.
- Failure: HTTP 401, `{"error": true, "error_class": "Msf::RPC::Exception", "error_message": "Login Failed"}`.
- Bad/expired token on any call: HTTP 401, `{"error": true, "error_class": "Msf::RPC::Exception", "error_message": "Invalid Authentication Token"}`. Client re-logins once and retries once.
- `auth.logout` args: `[token, token_to_remove]` -> `{"result": "success"}`.

## Errors (any method)
HTTP 500 (or 401 as above), map `{"error": true, "error_class": str, "error_message": str, "error_backtrace": [str]?}`. HTTP status alone is not enough: always also check the `error` key.

## Methods and response shapes (fields we need)
- `core.version` -> `{"version": str, "ruby": str, "api": str}`
- `db.status` -> `{"driver": str, "db": str}` (db may be absent when no DB)
- `db.workspaces` -> `{"workspaces": [{"id": int, "name": str}]}`
- `db.hosts` (arg: map `{"workspace": name}`) -> `{"hosts": [{"address": str, "mac": str, "name": str, "os_name": str, "os_flavor": str, "state": str, "svcs"?: int, "vulns"?: int}]}`
- `db.services` -> `{"services": [{"host": str, "port": int, "proto": str, "name": str, "state": str, "info": str}]}`
- `db.vulns` -> `{"vulns": [{"host": str, "name": str, "refs": str}]}`
- `db.loots` -> `{"loots": [{"host": str, "ltype": str, "name": str, "info": str, "data"?: str}]}`
- `module.exploits|auxiliary|post|payloads|encoders|nops|evasion` -> `{"modules": [str]}` (names WITHOUT type prefix, e.g. `windows/smb/foo`)
- `module.search` (arg: query string) -> `[{"type": str, "name": str, "fullname": str, "rank": str, "disclosuredate": str}]` (a bare array, not a map; decoders accept both)
- `module.info` (args: type, name) -> `{"name": str, "description": str, "rank": str, "references": [..], "authors": [str]}`
- `module.options` (args: type, name) -> `{optname: {"type": str, "required": bool, "advanced": bool, "desc": str, "default": any?, "enums": [str]?}}` (map keyed by option name, no wrapper)
- `module.compatible_payloads` (arg: exploit name) -> `{"payloads": [str]}`
- `module.execute` (args: type, name, options map) -> `{"job_id": int|null, "uuid": str}`; payload generation returns `{"payload": bin}`.
- `module.check` (args: type, name, options map) -> `{"job_id": int, "uuid": str}` (result is read from the job/console output)
- `console.create` -> `{"id": str, "prompt": str, "busy": bool}`
- `console.list` -> `{"consoles": [{"id": str, "prompt": str, "busy": bool}]}`
- `console.read` (arg: id) -> `{"data": str, "prompt": str, "busy": bool}`; data is the NEW output since the last read; may contain ANSI escapes.
- `console.write` (args: id, data with trailing newline) -> `{"wrote": int}`
- `console.destroy` (arg: id) -> `{"result": "success"}`
- `session.list` -> `{ "<id>": {"type": "shell"|"meterpreter", "tunnel_local": str, "tunnel_peer": str, "via_exploit": str, "via_payload": str, "desc": str, "info": str, "workspace": str, "session_host": str, "session_port": int, "target_host": str, "username": str, "uuid": str, "exploit_uuid": str, "routes": str, "arch": str, "platform": str} }` (map keyed by session id as string)
- `session.shell_read` (args: id, ptr?) -> `{"seq": int, "data": str}`; `session.shell_write` (args: id, data) -> `{"write_count": int}`
- `session.meterpreter_write` (args: id, data) -> `{"result": "success"}`; `session.meterpreter_read` (arg: id) -> `{"data": str}`; `session.meterpreter_run_single` (args: id, cmd) -> `{"result": "success"}`
- `session.stop` (arg: id) -> `{"result": "success"}`
- `job.list` -> `{ "<id>": "<name>" }`; `job.info` (arg: id) -> `{"jid": int, "name": str, "start_time": int}`; `job.stop` (arg: id) -> `{"result": "success"}`

Option values in `module.execute` are sent as a msgpack map of str -> str|int|bool.
