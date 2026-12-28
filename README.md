# fastaudit

`fastaudit` is a lightweight execution guard for running LLM-generated Python in a normal Python process.

It aims to prevent accidental damage from broad file operations, unexpected subprocess calls, and tool use outside approved working directories. It is not a hardened sandbox for adversarial code.

The first `mk_audit()` call installs one process-wide Python audit hook. Each call creates an audit context. Permission checks run only while that context is active.

On Python 3.12 and newer, `sys.monitoring` also raises audit events for non-stdlib native calls. Native modules can declare safe calls through `fastaudit_safe_native` entry points. Packaged monitor hooks can also handle native calls.

`fastaudit` requires Python 3.12 or newer. Native call monitoring is enabled by default; pass `monitor_calls=False` to use audit-hook-only mode or to avoid monitoring overhead.

## Why this exists

An LLM can respond to a failed command by trying another approach or broadening a file search. It can also use an available tool without understanding its side effects. These attempts to complete a task can damage files or start processes the user did not intend.

`fastaudit` is intended to catch mistakes such as deleting files in the wrong project or writing into a user’s home directory. It helps with:

- blocking subprocess and process-escape operations unless explicitly allowed
- allowing writes only under approved roots
- allowing broad read access where appropriate
- making permission failures clear and immediate
- letting host policy callbacks allow trusted tools while ordinary generated code stays checked
- avoiding global audit state leaks across async tasks

## Audit hook categorization

The audit hook denies process-escape events such as subprocess execution. It checks filesystem writes and deletions against a precomputed directory allowlist. Most of these operations change directory entries, so the checks apply to parent directories.

For a destination-only operation such as copy, only the destination's parent is checked. Move, rename, and link operations check both paths because they can affect both locations.

The hook generally ignores read-only operations. It allows truncation through a file descriptor on the assumption that opening the descriptor already passed the path check.

The filesystem setup is trusted, including existing symlinks. Parent-directory checks do not prevent a symlink inside an allowed directory from pointing outside the allowed roots. The user controls this layout and is assumed not to have created hostile links.

Restrict symlink and hard-link creation. The new link's parent must be allowed. Either deny link targets or require them to resolve inside an allowed root.

## Threat model

`fastaudit` assumes:

- the surrounding process, user account, workspace, and pre-existing filesystem layout are trusted
- code is LLM-generated or LLM-directed, not actively trying to exploit races, pre-planted symlinks, or CPython internals
- accidental overreach is the main risk
- rich user tools may need access that ordinary generated code should not have
- Solveit or the host application controls the execution wrapper

It does not assume:

- Python introspection is unavailable
- frames, closures, or modules are impossible to inspect
- same-process execution can provide a hard security boundary
- OS-level sandboxing is unnecessary for adversarial workloads

For adversarial code, use a subprocess, container, VM, or OS-level policy.

## Audit scope

Auditing is opt-in per logical task. The audit hook and optional call monitor are registered globally. Permission checks run only while `audit_perms()` is active.

A single `ContextVar` stores the active configuration and where the guard was entered. Unrelated coroutines keep their own state across `await` calls. Child tasks inherit the context at creation time. Exiting a scope restores the previous state. Threads are restricted because they don't necessarily inherit the current context.

Entering `audit_perms()` records the thread id, thread name, current asyncio task, and call chain. If an operation is denied in another thread or task, its error message identifies where the context was entered. This covers inherited or leaked copies of the context. A denial on the same stack omits the extra note because its call chain already identifies the origin.

The hook is constructed once in a closure. Allowed roots and callbacks are stored in the active context's configuration. Event-classification sets use `frozenset`. The hook captures `realpath`, `dirname`, `fsdecode`, and `os.sep` as local names.

The hook does not depend on mutable globals that generated code could clear or replace. This prevents accidental disabling during retries after a `PermissionError`, such as clearing a deny set or replacing a helper. It does not prevent deliberate introspection or frame walking.

## Permission model

The policy classifies audit events into these groups:

- guard configuration events (`audit_perms.*`), always denied while a guard is active
- events explicitly allowed
- events where the first path argument is checked
- events where the destination path is checked
- events where both source and destination paths are checked
- special cases such as `open`, `os.truncate`, and sensitive `object.__setattr__`
- everything else, including package-defined audit events, is denied unless `before_deny` allows it

Writes and filesystem mutations are allowed only when the relevant parent directory is inside an approved root.

Reads are generally allowed.

Subprocess creation and similar process escapes are denied by default.

Most environment-variable updates are allowed. Updates to sensitive variables require permission from `before_deny`. These variables control command lookup, Python/import behavior, dynamic loading, virtual environments, home/user identity, shell selection, or temporary directories.

Thread creation is denied by default. One exception permits asyncio to create its default executor thread from `BaseEventLoop.run_in_executor`, for example during DNS resolution. This permits the `asyncio_` worker thread. It does not permit general user-created threads.

The allowed root `'.'` means the current directory at the time of each checked operation. It follows permitted `chdir` calls into child directories. For `os.chdir`, the path check applies to the destination directory itself. It does not check the destination's parent.

Pass `None` as the roots argument to `mk_audit` to remove path restrictions. An empty collection permits no paths.

Non-stdlib native calls raise a `fastaudit.call` audit event while `audit_perms()` is active when `monitor_calls=True`. Python calls, stdlib calls, safe native entry point prefixes, and packaged monitor-hook suppressions are ignored by the call monitor. With `monitor_calls=False`, only normal Python audit-hook events are checked.

`CALL` instrumentation runs only while at least one monitoring context is active. A reference count tracks context entries and exits. The first entry enables `CALL` events with `sys.monitoring.set_events()`. The last exit disables them.

Between audit contexts, code objects lazily remove instrumentation and run with zero monitoring overhead. This includes code that calls native modules not declared safe. Each context entry calls `sys.monitoring.restart_events()` to re-enable call sites disabled in an earlier context.

Events remain globally enabled while any monitoring context is active. Non-audited code does not disable unmatched call sites. Concurrent non-audited code therefore cannot stop an active context from observing a shared call site.

Native modules can declare safe call prefixes with the `fastaudit_safe_native` entry point group:

```toml
[project.entry-points.fastaudit_safe_native]
mymarkdown = "mymarkdown._rust"
```

`fastaudit` reads the entry point values as module prefixes. It does not load the entry points or import the target modules. Missing or unloadable modules are harmless. A value of `mymarkdown._rust` allows native calls from `mymarkdown._rust` and `mymarkdown._rust.*`, but not `mymarkdown.io`.

Packages can also expose reusable monitor and audit hooks:

```toml
[project.entry-points.fastaudit_monitor_hook]
mypkg = "mypkg.fastaudit:monitor"

[project.entry-points.fastaudit_audit_hook]
mypkg = "mypkg.fastaudit:before_deny"
```

Monitor hooks use the `on_call` signature. Audit hooks use the `before_deny` signature.

The bundled `lxml` monitor hook checks callee names without importing `lxml`. It disables monitoring for ordinary `lxml.` native calls. These known file writers remain blocked as `fastaudit.call` events:

- `lxml.etree._ElementTree.write`
- `lxml.etree._ElementTree.write_c14n`
- `lxml.etree.xmlfile`
- `lxml.etree.xmlfile.__enter__`
- `lxml.etree._XSLTResultTree.write_output`

Some packages have import-time side effects that raise sensitive audit events. For example, a package may set function `__code__` or class `__qualname__` while it is being imported. A package or host can declare those imports trusted:

```toml
[project.entry-points.fastaudit_import_allow]
mypkg = "mypkg"
```

Entries are module prefixes. For example, `mypkg` includes `mypkg.submodule`. Reading the metadata does not import these modules.

Before denying an ordinary event, fastaudit checks the stack for a frame in an allowed module. If that module's `__spec__` is initializing, it allows the event without calling `before_deny`. Guard configuration remains protected. Hosts can supply `allow_imports=('mypkg',)` to `mk_audit()` or extend an existing guard's list outside the audit scope.

### get/set attr hooks

The `object.__setattr__` audit event covers a fixed set of sensitive assignments:

- Setting `__name__`, `__qualname__`, `__module__`, `__bases__`, `__doc__`, or `__type_params__` on a type or class. These use `check_set_special_type_attr` in `Objects/typeobject.c`.
- Reassigning `__class__` on any object. This uses `object_set_class` in the same file.
- Setting `__code__`, `__defaults__`, or `__kwdefaults__` on a function. These use the corresponding setters in `Objects/funcobject.c`.

Other attribute assignments bypass the audit hook. These include `C.x = 1`, instance attributes, and dunders such as `__abstractmethods__` and `__annotations__`. The latter write directly through `PyDict_SetItem`.

`@dataclass` triggers an event because it sets `cls.__doc__`. `namedtuple` triggers one because it sets `cls.__module__`. In contrast, `class C: pass; C.x = 1; C.foo = lambda self: None` triggers no event.

The complete list is in CPython's [`Objects/typeobject.c`](https://github.com/python/cpython/blob/v3.12.0/Objects/typeobject.c) and [`Objects/funcobject.c`](https://github.com/python/cpython/blob/v3.12.0/Objects/funcobject.c). The public documentation describes "certain sensitive attribute assignments" without enumerating them.

## Host policy

Some user-provided tools need permissions that ordinary generated code should not have. For instance, a search tool may need to call `rg`, or a helper may need to spawn a tightly controlled subprocess.

Use `before_deny` to grant exceptions to ordinary checks. Fastaudit calls it before raising `PermissionError` for an operation it would otherwise block:

```python
before_deny(event, args, frame, msg, data, calls)
```

The callback arguments are:

- `event`: the audit event name.
- `args`: the audit arguments. For `fastaudit.call`, these are `(caller, module, qualname, chain)`. The `on_call` callback receives the dotted callee name instead.
- `frame`: the first stack frame outside fastaudit.
- `msg`: the error message.
- `data`: the current host data.
- `calls`: active tracked calls.

A truthy return value allows the operation. A falsey value denies it. Exceptions from the callback propagate.

Libraries can define their own audit events without depending on fastaudit. The host decides which to allow. The `audit_perms.` prefix is reserved for guard configuration.

Allowed event entries ending in `.` match prefixes. For example, `http.client.` permits `http.client.connect` and `http.client.send`.

For other non-stdlib native calls, pass `on_call` to run a callback before the `fastaudit.call` event. This requires `monitor_calls=True`:

```python
on_call(caller, callee, fn, code, off, data, calls)
```

Its arguments identify the caller, callee, function object, code object, and bytecode offset. It also receives the current host data and active tracked calls.

Return `False` to suppress the audit event for this call. Return `sys.monitoring.DISABLE` to disable the monitored call site. Exceptions from the callback propagate.

You can re-enter the same configuration. Inside a guard, creating another guard, entering a different configuration, calling `set_data` or calling `add_imports` raises `PermissionError`. Neither `before_deny` nor a packaged audit callback can grant an exception.

After an `await`, the tool that started an operation may no longer appear on the stack. `track_call` records the original coroutine function and its arguments for the duration of each call. It leaves synchronous functions unchanged.

One subprocess launch can produce several audit events. On POSIX, CPython can report the low-level launch after `subprocess.Popen`. Authorize each event separately. This example grants the exception only while a tool in the host's trusted set is running:

```python
def before_deny(event, args, frame, msg, data, calls):
    return event in ('subprocess.Popen', '_posixsubprocess.fork_exec', 'os.posix_spawn') and any(c.fn in data for c in calls)
```

When a wrapped call returns, it expires even in a child task that inherited it. For an independent stack, create a `CallTracker`. Use `with tracker.track(fn, args, kwargs):` for a manual scope or `tracker.wrap(fn)` for a coroutine. Read that stack with `tracker.active()`. The callbacks' `calls` argument contains only the default stack.

`audit_state()` returns a debug snapshot with `safe_native`, `import_allow`, `monitoring`, `tool_id`, `active`, `monitor_on`, and `monitor_calls`. The `monitor_on` field counts active monitoring contexts.

`mk_audit()` uses `sys.monitoring` tool id `3` by default when call monitoring is enabled. Pass `tool_id=...` if the host already uses that id.

## Set policy outside the guard

Keep the guard and its configuration out of the namespace you pass to generated code. Use absolute roots for fixed locations. Pass immutable policy values, and have callbacks consult `data` rather than a live global registry. For example, a host with an async cell runner can let a trusted search tool run a subprocess:

```python
guard = mk_audit([workspace.resolve()], before_deny=before_deny, data=frozenset([search]))
tools = {'search': track_call(search)}
with guard():
    await run_cell(code, tools)

guard.set_data(frozenset())        # Withdraw the exception for subsequent runs
guard.add_imports('trusted_pkg')   # Allow initialization of this package and its submodules
```

Each entry captures the current configuration. Changing the guard in another task affects later entries, not the running one. Fastaudit passes `data` by reference. A frozen collection of mutable objects won't protect their contents. To revoke an import exception, create a fresh guard with the desired prefixes.

## Implementation notes

When maintaining the hook, bind or freeze these dependencies at construction time:

- approved roots
- safe native module prefixes from `fastaudit_safe_native` entry points
- import-allowed module prefixes from `fastaudit_import_allow` entry points
- allowed and checked audit event sets
- write flags
- path helpers such as `realpath`, `dirname`, and `fsdecode`
- frame lookup helper
- call-monitor helpers and callbacks

Keep enforcement independent of mutable globals. This prevents accidental disabling by clearing a deny set or replacing a helper. It does not protect against deliberate frame walking or introspection.

## Limitations

`fastaudit` does not provide a hard security boundary.

Known limitations:

- same-process Python code can inspect a lot of runtime state
- pre-existing writable file descriptors may bypass path-open checks
- host callbacks can do anything their implementation permits
- thread support is intentionally restricted unless explicitly designed for
- The `CALL` event in `sys.monitoring` does not fire for operators invoked by dedicated bytecode opcodes. Examples include `BINARY_OP` (`a + b`), `BINARY_SUBSCR` (`a[i]`), and comparisons. They dispatch to C-level numeric, subscript, or comparison slots without a "call" in PEP 669's model. Explicit dunder calls such as `a.__add__(b)` do fire `CALL`.

## Release

Label GitHub issues with `bug`, `enhancement`, or `breaking`. Then run:

```bash
ship-gh
ship-pypi
ship-bump
```
