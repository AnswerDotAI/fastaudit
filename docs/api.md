---
title: Python API
description: Guard LLM-generated Python with scoped audit hooks and call tracking
module: fastaudit.core
---

`fastaudit` registers a Python audit hook and optional `sys.monitoring` call monitor that enforce a filesystem and process policy while a task's context manager is active.

## Creating and inspecting an audit guard

`mk_audit` configures allowed write roots, optional host callbacks (`before_deny` and `on_call`), and allowed native imports, and returns a reusable context manager. The returned context manager exposes `.set_data(d)` and `.add_imports(*mods)` to update host policy data and allowed import prefixes.

```python
audit_perms = mk_audit(['/tmp', '/workspace'])
with audit_perms():
    open('/tmp/out.txt', 'w').write('ok')
```

{{< doc mk_audit >}}

{{< doc audit_state >}}

## Tracking trusted calls

Host tools that run inside an audited block can use `track_call` (for coroutines) or `CallTracker.track` (as a context manager) to record active trusted calls in a `ContextVar`. Policy callbacks read `active_calls()` to inspect which trusted tool triggered an audit event.

```python
@track_call
async def fetch_doc(url):
    return active_calls()
```

{{< doc track_call >}}

{{< doc active_calls >}}

{{< doc CallTracker >}}

{{< doc CallTracker.track >}}

{{< doc CallTracker.active >}}

{{< doc CallTracker.wrap >}}

{{< doc TrackedCall >}}

## Built-in call monitors

`lxml_monitor` is an `on_call` callback for `mk_audit` that disables call monitoring on read-only `lxml` C methods while still auditing file-writing methods.

{{< doc fastaudit.hooks.lxml_monitor >}}
