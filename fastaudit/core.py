"""Guard LLM-generated Python with scoped audit hooks, `sys.monitoring` call monitoring, and trusted-call tracking.

`mk_audit` installs a process-wide Python audit hook and optional `sys.monitoring` call monitor that enforce a filesystem and process policy while its context manager is active. The returned context manager exposes `.set_data(d)` and `.add_imports(*mods)` to update host policy data and allowed import prefixes.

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
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
from importlib.metadata import entry_points

_audit_1st = {'os.chmod', 'os.chown', 'os.chflags', 'os.mkdir', 'os.remove', 'os.removexattr', 'os.rmdir', 'os.setxattr',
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

_AuditCfg = namedtuple('AuditCfg', 'oks before_deny on_call data monitor_calls import_allow')
_state_attr = '_fastaudit_state'


"""## Audit guards

Configure allowed write roots, policy callbacks, and native import allowlists, or inspect the active guard state.
"""


def mk_audit(
    oks: list | tuple | None, # Allowed write root paths (`'.'` resolves dynamically to cwd; `None` allows all paths)
    before_deny=None,         # Optional `(event, args, frame, msg, data, calls) -> bool` callback; return truthy to allow
    on_call=None,             # Optional `(caller, callee, fn, code, off, data, calls)` monitor hook; return `False` to allow or `sys.monitoring.DISABLE`
    data=None,                # Arbitrary host policy data forwarded to `before_deny` and `on_call`
    tool_id: int = 3,         # `sys.monitoring` tool ID (0–5) used when `monitor_calls=True`
    monitor_calls: bool = True, # Enable Python 3.12+ `sys.monitoring` native C-call auditing
    allow_imports=(),         # Extra module prefixes allowed to run unrestricted during import initialization
):                            # Reusable context manager with `.set_data(d)` and `.add_imports(*mods)` helpers
    "Create a scoped audit-hook context manager enforcing `oks` write roots and optional native call monitoring."
    return _get_mk_audit()(oks, before_deny, on_call, data, tool_id, monitor_calls, allow_imports)


def audit_state() -> dict: # Dict with `safe_native`, `monitoring`, `tool_id`, `active`, `monitor_on`, `monitor_calls`, `import_allow`
    "Return the current process-wide `fastaudit` configuration and active guard status."
    return _get_mk_audit().audit_state()


"""## Tracking trusted calls

Host tools running inside an audited block use `track_call` (for coroutines) or `CallTracker.track` (as a context manager) to record active trusted calls in a `ContextVar`, so policy callbacks can inspect `active_calls()`.
"""


TrackedCall = namedtuple('TrackedCall', 'fn args kwargs module qualname name')
TrackedCall.__doc__ = "Metadata tuple `(fn, args, kwargs, module, qualname, name)` for one active trusted call."


class _ActiveCall:
    def __init__(self, call): self.call,self.active = call,True


class CallTracker:
    "Track active trusted calls in a `ContextVar` for inspection inside audit callbacks."
    def __init__(
        self,
        name: str = 'fastaudit_active_calls', # `ContextVar` name storing the stack of active calls
    ):
        self.ctx = ContextVar(name, default=())

    def _call(self, fn, args=(), kwargs=None):
        if args is None: args = ()
        if kwargs is None: kwargs = {}
        module = getattr(fn, '__module__', None)
        qualname = getattr(fn, '__qualname__', getattr(fn, '__name__', None))
        name = f'{module}.{qualname}' if module and qualname else qualname
        return TrackedCall(fn, tuple(args), dict(kwargs), module, qualname, name)

    @contextmanager
    def track(
        self,
        fn,             # Trusted callable being entered
        args: tuple = (), # Positional arguments recorded on the `TrackedCall`
        kwargs: dict | None = None, # Keyword arguments recorded on the `TrackedCall`
    ):                  # Yields the recorded `TrackedCall`
        "Context manager pushing `fn` onto the active trusted-call stack while its body runs."
        o = _ActiveCall(self._call(fn, args, kwargs))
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

def _new_state():
    ctx = ContextVar('fastaudit_cfg', default=None)
    write_flags = os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_TRUNC|os.O_APPEND
    audit_1st,audit_dst,audit_both = map(frozenset, (_audit_1st,_audit_dst,_audit_both))
    audit_allow = frozenset(o for o in _audit_allow if not o.endswith('.'))
    audit_allow_prefix = tuple(o for o in _audit_allow if o.endswith('.'))
    audit_check = audit_1st|audit_dst|audit_both|{'open','os.chdir','os.truncate','object.__setattr__'}
    octx = ContextVar('fastaudit_origin', default=None)
    realpath,dirname,fsdecode,sep,getframe = os.path.realpath,os.path.dirname,os.fsdecode,os.sep,sys._getframe
    get_ident,cur_thread = threading.get_ident,threading.current_thread
    mon,audit,stdlib = getattr(sys, 'monitoring', None),sys.audit,frozenset(sys.stdlib_module_names)
    def clean_mods(ms):
        if isinstance(ms, str): ms = (ms,)
        return tuple(m.strip() for m in ms if m and m.strip())
    def add_mods(a, b): return tuple(sorted(set(a)|set(clean_mods(b))))
    safe_native = tuple(sorted(set(clean_mods(ep.value for ep in entry_points(group='fastaudit_safe_native')))))
    import_allow = tuple(sorted(set(clean_mods(ep.value for ep in entry_points(group='fastaudit_import_allow')))))
    monitor_hooks = tuple(ep.load() for ep in entry_points(group='fastaudit_monitor_hook')) if mon else ()
    audit_hooks = tuple(ep.load() for ep in entry_points(group='fastaudit_audit_hook'))
    get_active_calls = active_calls
    state = {'tool_id':None, 'on':0}
    mlock = threading.Lock()

    def frame_name(f): return f"{f.f_globals.get('__name__')}.{f.f_code.co_qualname}"

    def owner_mod(fn, obj):
        "Module of inherited C method `fn` on `obj`; skip Python overrides so a `super()` call to a builtin (NamedStyleList.append -> list.append) attributes to builtins, not the subclass."
        nm = getattr(fn, '__name__', None)
        if not nm: return
        for cls in type(obj).__mro__:
            m = cls.__dict__.get(nm)
            if m is not None and not isinstance(m, types.FunctionType): return getattr(cls, '__module__', None)

    def func_mod(fn):
        fn = unwrap_call(fn)
        mod = getattr(fn, '__module__', None)
        cls = getattr(fn, '__objclass__', None)
        if not mod and cls is not None: mod = getattr(cls, '__module__', None)
        s = getattr(fn, '__self__', None)
        if not mod and s is not None: mod = owner_mod(fn, s) or getattr(type(s), '__module__', None)
        return mod

    def func_name(fn, mod=None):
        fn = unwrap_call(fn)
        if mod is None: mod = func_mod(fn)
        nm = getattr(fn, '__qualname__', getattr(fn, '__name__', None))
        return f'{mod}.{nm}' if mod and nm else None

    def is_stdlib_mod(mod): return bool(mod) and mod.split('.', 1)[0] in stdlib

    def module_allowed(mod, allowed): return bool(mod) and any(mod==p or mod.startswith(p+'.') for p in allowed)

    def is_safe_native_mod(mod): return module_allowed(mod, safe_native)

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
        fn = unwrap_call(fn)
        if isinstance(fn, (types.FunctionType, types.MethodType)): return True
        # Extension types are native constructors even though isinstance(cls, type).
        if isinstance(fn, type): return '__module__' in getattr(fn, '__dict__', {})
        return hasattr(getattr(type(fn), '__call__', None), '__code__')

    def external_frame():
        f = getframe()
        while f:
            if not frame_name(f).startswith('fastaudit.'): return f
            f = f.f_back

    def spec_initializing(spec):
        try: return object.__getattribute__(spec, '__dict__').get('_initializing', False)
        except (AttributeError,TypeError): return False

    def importing_allowed_module(allowed):
        if not allowed: return
        f = getframe()
        while f:
            g = f.f_globals
            if spec_initializing(g.get('__spec__')) and module_allowed(g.get('__name__'), allowed): return True
            f = f.f_back

    def env_denied(k):
        try: k = fsdecode(k).upper()
        except (OSError,TypeError,ValueError): return True
        return k in _env_deny or k.startswith(_env_deny_prefix)

    def call_chain(event=None, args=(), extra=None):
        if event=='fastaudit.call' and len(args)>2: return args[2]
        fs = []
        f = getframe()
        while f:
            nm = frame_name(f)
            if not nm.startswith('fastaudit.'): fs.append(nm)
            f = f.f_back
        if extra: fs.insert(0, extra)
        return ' -> '.join(reversed(fs))

    def err_args(event, args): return args[:2] if event=='fastaudit.call' and len(args)>2 else args

    def err_msg(event, args): return f"Audit: {event} blocked in sandbox with args: {err_args(event, args)}\nCall chain: {call_chain(event, args)}"

    def in_frame(mod, qual):
        f = getframe()
        while f:
            if f.f_globals.get('__name__')==mod and f.f_code.co_qualname==qual: return True
            f = f.f_back

    def asyncio_executor_thread(args):
        t = getattr(args[0], '__self__', None)
        return getattr(t, 'name', '').startswith('asyncio_') and in_frame('asyncio.base_events', 'BaseEventLoop.run_in_executor')

    def cur_task():
        try: return id(asyncio.current_task())
        except RuntimeError: return None

    def origin_note():
        o = octx.get()
        if o is None: return ''
        tid,tname,task,chain = o
        if tid==get_ident() and task==cur_task(): return ''
        return f"\nAudit context entered in thread {tname!r} by: {chain}"

    def deny(cfg, event, args, msg):
        msg += origin_note()
        if audit_hooks or cfg.before_deny:
            frame,calls = external_frame(),get_active_calls()
            for h in audit_hooks:
                if h(event, args, frame, msg, cfg.data, calls): return
            if cfg.before_deny and cfg.before_deny(event, args, frame, msg, cfg.data, calls): return
        raise PermissionError(msg)

    def ok_path(cfg, p, parent=False):
        if cfg.oks is None: return True
        try:
            p = fsdecode(p)
            if parent: p = dirname(p) or '.'
            rp = realpath(p or '.')
        except (OSError,TypeError,ValueError): return False
        cur = realpath('.')
        return any(rp==(cur if o=='.' else o) or rp.startswith((cur if o=='.' else o)+sep) for o in cfg.oks)

    def chk(cfg, event, args):
        if event in audit_allow or event.startswith(audit_allow_prefix): return
        if event in ('_thread.start_new_thread','_thread.start_joinable_thread') and asyncio_executor_thread(args): return
        if event.startswith('audit_perms.'): return deny(cfg, event, args, err_msg(event, args))
        if importing_allowed_module(cfg.import_allow): return
        if event in ('os.putenv','os.unsetenv'):
            if env_denied(args[0]): return deny(cfg, event, args, err_msg(event, args))
            return
        if event not in audit_check: return deny(cfg, event, args, err_msg(event, args))
        if event=='object.__setattr__':
            if args[1] in ('__name__', '__qualname__', '__bases__', '__class__', '__defaults__', '__doc__','__module__'): return
            return deny(cfg, event, args, err_msg(event, args))
        ps = []
        if event=='open':
            path,mode,flags = args
            if isinstance(mode,str) and not set('wax+') & set(mode): return
            if mode is None and not flags & write_flags: return
            ps = [path]
        elif event=='os.chdir':
            if not ok_path(cfg, args[0]): return deny(cfg, event, args, f"{event} {args[0]!r} not in {cfg.oks}")
            return
        elif event=='os.truncate':
            if isinstance(args[0],int): return
            ps = [args[0]]
        elif event in audit_1st: ps = [args[0]]
        elif event in audit_dst: ps = [args[1]]
        elif event in audit_both: ps = args[:2]
        for p in ps:
            # NamedTemporaryFile audits open(<dir>,'w+') with the directory as the path, so also accept p itself
            if not (ok_path(cfg, p, parent=True) or ok_path(cfg, p)): deny(cfg, event, args, f"{event} {p!r} not in {cfg.oks}")

    def hook(event, args):
        cfg = ctx.get()
        if cfg is None: return
        try: chk(cfg, event, args)
        except PermissionError as e:
            e.__traceback__ = None
            raise

    def call_cb(code, off, fn, arg0):
        if code is call_cb.__code__ or callee_is_python(fn): return mon.DISABLE
        mod = func_mod(fn)
        if is_stdlib_mod(mod) or is_safe_native_mod(mod): return mon.DISABLE
        cfg = ctx.get()
        if cfg is None or not cfg.monitor_calls: return
        caller,callee = frame_name(getframe(1)),func_name(fn, mod)
        if not callee: return
        if monitor_hooks or cfg.on_call:
            calls = get_active_calls()
            for h in monitor_hooks:
                res = h(caller, callee, fn, code, off, cfg.data, calls)
                if res is mon.DISABLE: return mon.DISABLE
                if res is False: return
            if cfg.on_call:
                res = cfg.on_call(caller, callee, fn, code, off, cfg.data, calls)
                if res is mon.DISABLE: return mon.DISABLE
                if res is False: return
        try: audit('fastaudit.call', caller, callee, call_chain(extra=callee))
        except PermissionError as e:
            e.__traceback__ = None
            raise

    def install_call_monitor(tool_id):
        if not mon: raise RuntimeError('monitor_calls=True requires Python 3.12+ sys.monitoring')
        if (old:=state['tool_id']) is not None:
            if old!=tool_id: raise RuntimeError(f'fastaudit already uses sys.monitoring tool id {old}')
            return
        if (tool:=mon.get_tool(tool_id)) == 'fastaudit':
            mon.set_events(tool_id, 0)
            mon.register_callback(tool_id, mon.events.CALL, None)
            mon.free_tool_id(tool_id)
        elif tool: raise RuntimeError(f'sys.monitoring tool id {tool_id} is already used by {tool!r}')
        mon.use_tool_id(tool_id, 'fastaudit')
        mon.register_callback(tool_id, mon.events.CALL, call_cb)
        state['tool_id'] = tool_id

    def monitor_on():
        with mlock:
            state['on'] += 1
            if state['on']==1: mon.set_events(state['tool_id'], mon.events.CALL)
        mon.restart_events()

    def monitor_off():
        with mlock:
            state['on'] -= 1
            if not state['on']: mon.set_events(state['tool_id'], 0)

    def audit_state_():
        cfg = ctx.get()
        return dict(safe_native=safe_native, monitoring=mon is not None, tool_id=state['tool_id'], active=cfg is not None, monitor_on=state['on'],
            monitor_calls=None if cfg is None else cfg.monitor_calls, import_allow=import_allow if cfg is None else cfg.import_allow)

    def mk_audit_(oks, before_deny=None, on_call=None, data=None, tool_id=3, monitor_calls=True, allow_imports=()):
        audit('audit_perms.set_config', oks)
        if on_call and not monitor_calls: raise RuntimeError('on_call requires monitor_calls=True')
        if monitor_calls: install_call_monitor(tool_id)
        if oks is not None: oks = tuple('.' if o=='.' else realpath(os.path.expanduser(fsdecode(o))) for o in oks)
        cfg = _AuditCfg(oks, before_deny, on_call, data, monitor_calls, add_mods(import_allow, allow_imports))

        @contextmanager
        def cm():
            nonlocal cfg
            old = ctx.get()
            if old is not cfg: audit('audit_perms.set_config', cfg)
            tok = ctx.set(cfg)
            otok = octx.set((get_ident(), cur_thread().name, cur_task(), call_chain()))
            mc = cfg.monitor_calls
            if mc: monitor_on()
            try: yield
            finally:
                octx.reset(otok)
                ctx.reset(tok)
                if mc: monitor_off()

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
    sys.addaudithook(hook)
    return mk_audit_


def _get_mk_audit():
    mk_audit_ = getattr(sys, _state_attr, None)
    if mk_audit_ is None:
        mk_audit_ = _new_state()
        setattr(sys, _state_attr, mk_audit_)
    return mk_audit_
