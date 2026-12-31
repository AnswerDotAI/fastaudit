"""Guard LLM-generated Python with scoped audit hooks, `sys.monitoring` call monitoring, and trusted-call tracking.

`mk_audit` installs a process-wide Python audit hook and optional `sys.monitoring` call monitor that enforce a filesystem and process policy while its context manager is active. Outside an active guard, use `.set_data(d)` and `.add_imports(*mods)` to change the policy for future entries. Inside one, reconfiguration raises `PermissionError` even if a callback would allow it.

```python
audit_perms = mk_audit(['/tmp', '/workspace'])
with audit_perms():
    open('/tmp/out.txt', 'w').write('ok')
```

Blocked filesystem, environment, or native calls raise `PermissionError`. Passing `on_call` with `monitor_calls=False`, requesting call monitoring on Python older than 3.12, or conflicting on `tool_id` raises `RuntimeError`.
"""
# - order: 1
# - title: Audit guards and call tracking

__all__ = ['mk_audit', 'audit_state', 'CallTracker', 'TrackedCall', 'track_call', 'active_calls']
import asyncio, functools, inspect, os, sys, threading, types
from fastcore.utils import *
from collections import namedtuple
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from functools import wraps
from importlib.metadata import entry_points

_audit_1st = {'os.truncate', 'os.chmod', 'os.chown', 'os.chflags', 'os.mkdir', 'os.remove', 'os.removexattr', 'os.rmdir', 'os.setxattr',
    'shutil.chown', 'shutil.make_archive', 'shutil.rmtree', 'sqlite3.connect', 'tempfile.mkdtemp', 'tempfile.mkstemp'}
_audit_dst = {'shutil.copyfile', 'shutil.copymode', 'shutil.copystat', 'shutil.copytree', 'sqlite3.load_extension'}
_audit_both = {'os.link', 'os.rename', 'os.symlink', 'shutil.move', 'shutil.unpack_archive'}

_audit_allow = {'array.__new__', 'builtins.breakpoint', 'builtins.id', 'builtins.input', 'builtins.input/result', 'code.__new__', 'compile',
    # 'http.client.',
    'cpython.run_interactivehook', 'exec', 'fcntl.', 'ftplib.', 'function.__new__', 'gc.', 'glob.glob', 'glob.glob/2', 'imaplib.', 'import',
    'marshal.', 'mmap.__new__', 'object.__delattr__', 'object.__getattr__', 'os.fork', 'os.forkpty', 'os.fwalk', 'os.getxattr', 'os.listdir',
    'os.listdrives', 'os.listmounts', 'os.listvolumes', 'os.listxattr', 'os.lockf', 'os.scandir', 'os.utime', 'os.walk', 'pathlib.Path.glob',
    'pathlib.Path.rglob', 'pathlib.Path.walk', 'pdb.Pdb', 'pickle.find_class', 'poplib.', 'resource.prlimit', 'resource.setrlimit', 'setopencodehook', 'smtplib.',
    'socket.__new__', 'socket.getaddrinfo', 'socket.gethostbyaddr', 'socket.gethostbyname', 'socket.gethostname', 'socket.getnameinfo',
    'socket.getservbyname', 'socket.getservbyport', 'sqlite3.connect/handle', 'sqlite3.enable_load_extension', 'sys._current_exceptions',
    'sys._current_frames', 'sys._getframe', 'sys._getframemodulename', 'sys.set_asyncgen_hooks_finalizer', 'sys.set_asyncgen_hooks_firstiter', 'sys.setprofile', 'sys.settrace',
    'syslog.closelog', 'syslog.openlog', 'syslog.setlogmask', 'syslog.syslog', 'time.sleep', 'urllib.Request', 'webbrowser.open',
    'winreg.ConnectRegistry', 'winreg.EnumKey', 'winreg.EnumValue', 'winreg.ExpandEnvironmentStrings', 'winreg.OpenKey',
    'winreg.OpenKey/result', 'winreg.PyHKEY.Detach', 'winreg.QueryInfoKey', 'winreg.QueryReflectionKey', 'winreg.QueryValue'}
_env_deny = {'PATH', 'LD_LIBRARY_PATH', 'DYLD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'VIRTUAL_ENV', 'CONDA_PREFIX', 'HOME', 'USER',
    'LOGNAME', 'SHELL', 'TMPDIR', 'TEMP', 'TMP'}
_env_deny_prefix = ('PYTHON','PIP_','UV_')

_AuditCfg = namedtuple('AuditCfg', 'oks checks monitors data monitor_calls import_allow')
_state_attr = '_fastaudit_state'


"""## Audit guards

Configure allowed write roots, policy callbacks, and native import allowlists, or inspect the active guard state.
"""


def mk_audit(
    oks: list | tuple | None, # Allowed write root paths (`'.'` resolves dynamically to cwd; `None` allows all paths)
    before_deny=None,         # Optional `(event, args, frame, msg, data, calls) -> bool` callback; return truthy to allow ordinary events
    on_call=None,             # Optional `(caller, callee, fn, code, off, data, calls)` monitor hook; return `False` to allow or `sys.monitoring.DISABLE`
    data=None,                # Host policy data passed by reference to `before_deny` and `on_call`
    tool_id: int = 3,         # `sys.monitoring` tool ID (0–5) used when `monitor_calls=True`
    monitor_calls: bool = True, # Enable Python 3.12+ `sys.monitoring` native C-call auditing
    allow_imports=(),         # Extra module prefixes exempt from ordinary audit checks during import initialization
):                            # Reusable context manager with `.set_data(d)` and `.add_imports(*mods)` helpers
    "Create a scoped audit-hook context manager enforcing `oks` write roots and optional native call monitoring."
    checks = (before_deny,) if before_deny else ()
    monitors = (on_call,) if on_call else ()
    return _get_mk_audit()(_AuditCfg(oks, checks, monitors, data, monitor_calls, allow_imports), tool_id)


def audit_state() -> dict: # Dict with `safe_native`, `monitoring`, `tool_id`, `active`, `monitor_on`, `monitor_calls`, `import_allow`
    "Return the current process-wide `fastaudit` configuration and active guard status."
    return _get_mk_audit().audit_state()


"""## Tracking trusted calls

Use `track_call` to make coroutine calls visible to audit callbacks and `active_calls()`. For a separate stack, create a `CallTracker`, use `track` or `wrap`, and read its `active()` result explicitly.
"""


TrackedCall = namedtuple('TrackedCall', 'fn args kwargs module qualname name')
TrackedCall.__doc__ = "Metadata tuple `(fn, args, kwargs, module, qualname, name)` for one active trusted call."


class _ActiveCall:
    def __init__(self, fn, args, kwargs):
        if args is None: args = ()
        if kwargs is None: kwargs = {}
        module = getattr(fn, '__module__', None)
        qualname = getattr(fn, '__qualname__', getattr(fn, '__name__', None))
        name = f'{module}.{qualname}' if module and qualname else qualname
        self.call = TrackedCall(fn, tuple(args), dict(kwargs), module, qualname, name)
        self.active = True


class CallTracker:
    "Track active trusted calls in a `ContextVar` for inspection inside audit callbacks."
    def __init__(
        self,
        name: str = 'fastaudit_active_calls', # `ContextVar` name storing the stack of active calls
    ):
        self.ctx = ContextVar(name, default=())


    @contextmanager
    def track(
        self,
        fn,             # Trusted callable being entered
        args: tuple = (), # Positional arguments recorded on the `TrackedCall`
        kwargs: dict | None = None, # Keyword arguments recorded on the `TrackedCall`
    ):                  # Yields the recorded `TrackedCall`
        "Context manager pushing `fn` onto the active trusted-call stack while its body runs."
        o = _ActiveCall(fn, args, kwargs)
        tok = self.ctx.set(self.ctx.get()+(o,))
        try: yield o.call
        finally:
            o.active = False
            self.ctx.reset(tok)

    def active(self) -> tuple[TrackedCall, ...]: # Currently active `TrackedCall` entries in outer-to-inner order
        "Return the tuple of currently active trusted calls in this context."
        return tuple(o.call for o in self.ctx.get() if o.active)

    def wrap(
        self,
        fn, # Async coroutine function to wrap (non-coroutines and already-wrapped functions return unchanged)
    ):      # Wrapped coroutine function recording each call via `track`
        "Decorator wrapping an async function so each invocation is recorded by `track`."
        if getattr(fn, '_fastaudit_orig', None) is not None or not inspect.iscoroutinefunction(fn): return fn
        @wraps(fn)
        async def _fn(*args, **kwargs):
            with self.track(fn, args, kwargs): return await fn(*args, **kwargs)
        _fn._fastaudit_orig = fn
        return _fn


_default_call_tracker = CallTracker()
def track_call(
    fn, # Async coroutine function to wrap (non-coroutines and already-wrapped functions return unchanged)
):      # Wrapped coroutine function recording each call via the default `CallTracker`
    "Wrap an async function so each call is recorded in `active_calls()` while it runs."
    return _default_call_tracker.wrap(fn)


def active_calls() -> tuple[TrackedCall, ...]: # Currently active `TrackedCall` entries in outer-to-inner order
    """Return the tuple of currently active trusted calls recorded by `track_call`.

    ```{python}
    @track_call
    async def fetch_doc(url): return active_calls()

    calls = await fetch_doc('https://example.com')
    assert len(calls) == 1 and calls[0].qualname.endswith('fetch_doc')
    ```
    """
    return _default_call_tracker.active()

def _diagnostics(ctx, frames, frame_name, module_allowed):
    get_ident,cur_thread,get_active_calls,current_task = threading.get_ident,threading.current_thread,active_calls,asyncio.current_task

    def external_frame(): return next((f for f in frames() if not frame_name(f).startswith('fastaudit.')), None)

    def call_chain(extra=None):
        fs = [nm for f in frames() if not (nm:=frame_name(f)).startswith('fastaudit.')]
        if extra: fs.insert(0, extra)
        return ' -> '.join(reversed(fs))

    def task_id():
        try: return id(current_task())
        except RuntimeError: return None

    def origin(): return get_ident(),cur_thread().name,task_id(),call_chain()

    def origin_note():
        tid,tname,task,chain = ctx.get()[1]
        if tid==get_ident() and task==task_id(): return ''
        return f"\nAudit context entered in thread {tname!r} by: {chain}"

    def spec_initializing(spec):
        try: return object.__getattribute__(spec, '__dict__').get('_initializing', False)
        except (AttributeError,TypeError): return False

    def importing_allowed_module(allowed):
        if not allowed: return
        for f in frames():
            g = f.f_globals
            if spec_initializing(g.get('__spec__')) and module_allowed(g.get('__name__'), allowed): return True

    def deny(cfg, event, args, msg=None):
        if cfg is not None and importing_allowed_module(cfg.import_allow): return
        if msg is None:
            if event=='fastaudit.call':
                caller,mod,name,chain = args
                shown = caller,f'{mod}.{name}'
            else: shown,chain = args,call_chain()
            msg = f"Audit: {event} blocked in sandbox with args: {shown}\nCall chain: {chain}"
        msg += origin_note()
        if cfg is not None and cfg.checks:
            frame,calls = external_frame(),get_active_calls()
            for h in cfg.checks:
                if h(event, args, frame, msg, cfg.data, calls): return
        raise PermissionError(msg)

    return origin,call_chain,deny

def _event_hook(ctx, frames, deny):
    realpath,dirname,fsdecode,sep = os.path.realpath,os.path.dirname,os.fsdecode,os.sep
    write_flags = os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND
    write_modes = frozenset('wax+')
    env_names,env_prefixes = frozenset(_env_deny),_env_deny_prefix
    mutation_args = types.MappingProxyType(
        dict.fromkeys(_audit_1st, (0,)) | dict.fromkeys(_audit_dst, (1,)) | dict.fromkeys(_audit_both, (0,1)))
    audit_allow = frozenset(o for o in _audit_allow if not o.endswith('.'))
    audit_allow_prefix = tuple(o for o in _audit_allow if o.endswith('.'))

    def env_denied(k):
        try: k = fsdecode(k).upper()
        except (OSError,TypeError,ValueError): return True
        return k in env_names or k.startswith(env_prefixes)

    def asyncio_executor_thread(args):
        t = getattr(args[0], '__self__', None)
        if not getattr(t, 'name', '').startswith('asyncio_'): return False
        return any(f.f_globals.get('__name__')=='asyncio.base_events' and f.f_code.co_qualname=='BaseEventLoop.run_in_executor' for f in frames())

    def ok_path(cfg, p, parent=False):
        if cfg.oks is None: return True
        try:
            p = fsdecode(p)
            if parent: p = dirname(p) or '.'
            rp = realpath(p or '.')
        except (OSError,TypeError,ValueError): return False
        for root in cfg.oks:
            if root=='.': root = realpath('.')
            if rp==root or rp.startswith(root+sep): return True
        return False

    def check_path(cfg, event, args, i=0, parent=False):
        p = args[i]
        if not ok_path(cfg, p, parent): deny(cfg, event, args, f"{event} {p!r} not in {cfg.oks}")

    def check_open(cfg, args):
        path,mode,flags = args
        if isinstance(mode,str) and write_modes.isdisjoint(mode): return
        if mode is None and not flags & write_flags: return
        # NamedTemporaryFile audits open(<dir>, 'w+') with the directory as the path.
        if not ok_path(cfg, path, parent=True): check_path(cfg, 'open', args)

    def chk(cfg, event, args):
        if event.startswith('audit_perms.'): return deny(None, event, ())
        if event in audit_allow or event.startswith(audit_allow_prefix): return
        if event=='open': return check_open(cfg, args)
        if event=='os.chdir': return check_path(cfg, event, args)
        if event=='os.truncate' and isinstance(args[0],int): return
        if indices := mutation_args.get(event):
            for i in indices: check_path(cfg, event, args, i, parent=True)
            return
        if event in ('_thread.start_new_thread','_thread.start_joinable_thread') and asyncio_executor_thread(args): return
        if event in ('os.putenv','os.unsetenv') and not env_denied(args[0]): return
        if event=='object.__setattr__' and args[1] in ('__name__', '__qualname__', '__bases__', '__class__', '__defaults__', '__doc__','__module__'): return
        deny(cfg, event, args)

    def hook(event, args):
        cfg,_ = ctx.get()
        if cfg is None: return
        try: chk(cfg, event, args)
        except PermissionError as e:
            e.__traceback__ = None
            raise

    return hook

def _native_callback(ctx, safe_native, frame_name, call_chain, module_allowed):
    getframe,get_active_calls = sys._getframe,active_calls
    mon,audit,stdlib = sys.monitoring,sys.audit,frozenset(sys.stdlib_module_names)

    def owner_mod(fn, obj):
        "Module of inherited C method `fn` on `obj`; skip Python overrides so a `super()` call to a builtin (NamedStyleList.append -> list.append) attributes to builtins, not the subclass."
        nm = getattr(fn, '__name__', None)
        if not nm: return
        for cls in type(obj).__mro__:
            m = cls.__dict__.get(nm)
            if m is not None and not isinstance(m, types.FunctionType): return getattr(cls, '__module__', None)

    def func_mod(fn):
        if mod := getattr(fn, '__module__', None): return mod
        if mod := getattr(getattr(fn, '__objclass__', None), '__module__', None): return mod
        if (obj := getattr(fn, '__self__', None)) is not None: return owner_mod(fn, obj) or getattr(type(obj), '__module__', None)

    def unwrap_call(fn):
        while True:
            if isinstance(fn, functools.partial): fn = fn.func
            else:
                # Some callable objects mutate themselves in __getattr__, so the monitor must not probe __wrapped__ dynamically.
                try: d = object.__getattribute__(fn, '__dict__')
                except (AttributeError,TypeError): return fn
                if '__wrapped__' not in d: return fn
                fn = d['__wrapped__']

    def callee_is_python(fn):
        if isinstance(fn, (types.FunctionType, types.MethodType)): return True
        # Extension types are native constructors even though isinstance(cls, type).
        if isinstance(fn, type): return '__module__' in getattr(fn, '__dict__', {})
        return hasattr(getattr(type(fn), '__call__', None), '__code__')

    def call_cb(code, off, fn, arg0):
        # DISABLE applies to the site, not the callee. We can miss a change of target until
        # restart_events(), but monitoring every call can slow ordinary Python by orders of magnitude.
        if code is call_cb.__code__: return mon.DISABLE
        target = unwrap_call(fn)
        if callee_is_python(target): return mon.DISABLE
        mod = func_mod(target)
        if not mod: return
        if mod.partition('.')[0] in stdlib or module_allowed(mod, safe_native): return mon.DISABLE
        cfg,_ = ctx.get()
        if cfg is None or not cfg.monitor_calls: return
        name = getattr(target, '__qualname__', getattr(target, '__name__', None))
        if not name: return
        caller,callee = frame_name(getframe(1)),f'{mod}.{name}'
        if cfg.monitors:
            calls = get_active_calls()
            for h in cfg.monitors:
                res = h(caller, callee, fn, code, off, cfg.data, calls)
                if res is mon.DISABLE: return mon.DISABLE
                if res is False: return
        try: audit('fastaudit.call', caller, mod, name, call_chain(extra=callee))
        except PermissionError as e:
            e.__traceback__ = None
            raise

    return call_cb

class _Monitor:
    def __init__(self, mon, call_cb):
        self.mon,self.call_cb,self.lock = mon,call_cb,threading.Lock()
        self.tool_id,self.on = None,0

    def install(self, tool_id):
        m = self.mon
        if not m: raise RuntimeError('monitor_calls=True requires Python 3.12+ sys.monitoring')
        with self.lock:
            if self.tool_id is not None:
                if self.tool_id!=tool_id: raise RuntimeError(f'fastaudit already uses sys.monitoring tool id {self.tool_id}')
                return
            tool = m.get_tool(tool_id)
            if tool is None: m.use_tool_id(tool_id, 'fastaudit')
            elif tool == 'fastaudit': m.set_events(tool_id, 0)
            else: raise RuntimeError(f'sys.monitoring tool id {tool_id} is already used by {tool!r}')
            m.register_callback(tool_id, m.events.CALL, self.call_cb)
            self.tool_id = tool_id

    @contextmanager
    def watching(self):
        with self.lock:
            if not self.on: self.mon.set_events(self.tool_id, self.mon.events.CALL)
            self.on += 1
        try:
            self.mon.restart_events()
            yield
        finally:
            with self.lock:
                self.on -= 1
                if not self.on: self.mon.set_events(self.tool_id, 0)

def _new_state():
    from traceback import walk_stack
    ctx = ContextVar('fastaudit_cfg', default=(None,None))
    realpath,expanduser,fsdecode,getframe = os.path.realpath,os.path.expanduser,os.fsdecode,sys._getframe
    mon,audit = getattr(sys, 'monitoring', None),sys.audit

    def add_mods(mods, extra):
        if isinstance(extra, str): extra = (extra,)
        return tuple(sorted(set(mods).union(m.strip() for m in extra if m and m.strip())))

    def frame_name(f): return f"{f.f_globals.get('__name__')}.{f.f_code.co_qualname}"
    def module_allowed(mod, allowed): return bool(mod) and any(mod==p or mod.startswith(p+'.') for p in allowed)
    def frames(): return (frame for frame,_ in walk_stack(getframe(1)))

    origin,call_chain,deny = _diagnostics(ctx, frames, frame_name, module_allowed)

    eps = entry_points()
    safe_native = add_mods((), (e.value for e in eps.select(group='fastaudit_safe_native')))
    import_allow = add_mods((), (e.value for e in eps.select(group='fastaudit_import_allow')))
    monitor_hooks = tuple(e.load() for e in eps.select(group='fastaudit_monitor_hook')) if mon else ()
    audit_hooks = tuple(e.load() for e in eps.select(group='fastaudit_audit_hook'))
    call_cb = _native_callback(ctx, safe_native, frame_name, call_chain, module_allowed) if mon else None
    monitor = _Monitor(mon, call_cb)

    def audit_state_():
        cfg,_ = ctx.get()
        return dict(safe_native=safe_native, monitoring=mon is not None, tool_id=monitor.tool_id, active=cfg is not None, monitor_on=monitor.on,
            monitor_calls=None if cfg is None else cfg.monitor_calls, import_allow=import_allow if cfg is None else cfg.import_allow)

    def mk_audit_(cfg, tool_id):
        audit('audit_perms.set_config', cfg.oks)
        if cfg.monitors and not cfg.monitor_calls: raise RuntimeError('on_call requires monitor_calls=True')
        if cfg.monitor_calls: monitor.install(tool_id)
        oks = cfg.oks
        if oks is not None: oks = tuple('.' if o=='.' else realpath(expanduser(fsdecode(o))) for o in oks)
        cfg = cfg._replace(oks=oks, checks=audit_hooks+cfg.checks, monitors=monitor_hooks+cfg.monitors,
            import_allow=add_mods(import_allow, cfg.import_allow))

        @contextmanager
        def cm():
            snapshot = cfg
            if ctx.get()[0] is not snapshot: audit('audit_perms.set_config', snapshot)
            with monitor.watching() if snapshot.monitor_calls else nullcontext():
                tok = ctx.set((snapshot, origin()))
                try: yield
                finally: ctx.reset(tok)

        def set_data(d):
            nonlocal cfg
            audit('audit_perms.set_data', d)
            cfg = cfg._replace(data=d)
            return cfg.data

        def add_imports(*mods):
            nonlocal cfg
            audit('audit_perms.add_imports', mods)
            cfg = cfg._replace(import_allow=add_mods(cfg.import_allow, mods))
            return cfg.import_allow

        cm.set_data = set_data
        cm.add_imports = add_imports
        return cm

    mk_audit_.audit_state = audit_state_
    sys.addaudithook(_event_hook(ctx, frames, deny))
    return mk_audit_


def _get_mk_audit():
    mk_audit_ = getattr(sys, _state_attr, None)
    if mk_audit_ is None:
        mk_audit_ = _new_state()
        setattr(sys, _state_attr, mk_audit_)
    return mk_audit_
