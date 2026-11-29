"Built-in `sys.monitoring` call monitors registered via the `fastaudit_monitor_hook` entry-point group."
# - order: 2
# - title: Built-in call monitors

import sys

__all__ = ['lxml_monitor']

_LXML_WRITERS = {'lxml.etree._ElementTree.write', 'lxml.etree._ElementTree.write_c14n', 'lxml.etree._XSLTResultTree.write_output',
    'lxml.etree.xmlfile', 'lxml.etree.xmlfile.__enter__'}


def lxml_monitor(
    caller: str, # Qualified name of the calling Python function
    callee: str, # Qualified name of the native C callee
    fn,          # Callable object being invoked
    code,        # Caller code object
    off: int,    # Bytecode instruction offset
    data,        # Host policy data attached via `mk_audit(data=...)` or `.set_data()`
    calls: tuple,# Active `TrackedCall` entries from `active_calls()`
):               # `sys.monitoring.DISABLE` for read-only `lxml` C methods, else `None`
    "Disable `sys.monitoring` call auditing on read-only `lxml` C methods while keeping file-writing methods audited."
    # These native methods can write without Python open audit events.
    if callee.startswith('lxml.') and callee not in _LXML_WRITERS: return sys.monitoring.DISABLE
