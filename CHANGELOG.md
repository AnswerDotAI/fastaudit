<!-- do not remove -->

## 0.2.14

### Breaking Changes

- Report the module and qualified name separately for native calls ([#32](https://github.com/AnswerDotAI/fastaudit/pull/32)), thanks to [@jph00](https://github.com/jph00)


## 0.2.13

### Bug Fixes

- Prevent audit callbacks from allowing guard changes during execution ([#31](https://github.com/AnswerDotAI/fastaudit/pull/31)), thanks to [@jph00](https://github.com/jph00)


## 0.2.12

### Bug Fixes

- Prevent removal or renaming of an allowed root when its parent is off limits ([#30](https://github.com/AnswerDotAI/fastaudit/pull/30)), thanks to [@jph00](https://github.com/jph00)


## 0.2.11

### New Features

- Require Python 3.12 or newer ([#29](https://github.com/AnswerDotAI/fastaudit/pull/29)), thanks to [@jph00](https://github.com/jph00)


## 0.2.10

### New Features

- Allow None as roots in `mk_audit` to disable path restrictions ([#27](https://github.com/AnswerDotAI/fastaudit/issues/27))


## 0.2.9

### New Features

- Add more native entry points ([#24](https://github.com/AnswerDotAI/fastaudit/issues/24))


## 0.2.6

### New Features

- pandas ([#22](https://github.com/AnswerDotAI/fastaudit/issues/22))


## 0.2.5

### New Features

- Add deny-origin telemetry and refcounted CALL monitoring toggle ([#20](https://github.com/AnswerDotAI/fastaudit/issues/20))


## 0.2.4

### New Features

- Deny env var changes affecting process/import behavior; allow safe socket lookups ([#19](https://github.com/AnswerDotAI/fastaudit/issues/19))


## 0.2.3

### New Features

- Add `pathlib.Path.walk` ([#17](https://github.com/AnswerDotAI/fastaudit/issues/17))
- Add packaged monitor/audit hooks and import-allow entry points (with lxml monitor) ([#16](https://github.com/AnswerDotAI/fastaudit/issues/16))
- Include call chain in audit denial error messages ([#15](https://github.com/AnswerDotAI/fastaudit/issues/15))
- Allow additional dunder attributes in sandbox setattr audit ([#14](https://github.com/AnswerDotAI/fastaudit/pull/14)), thanks to [@kafkasl](https://github.com/kafkasl)


## 0.2.2

### New Features

- Correctly catch cython as native code ([#13](https://github.com/AnswerDotAI/fastaudit/issues/13))


## 0.2.1

### New Features

- expand `~` in allowed paths ([#5](https://github.com/AnswerDotAI/fastaudit/pull/5)), thanks to [@kafkasl](https://github.com/kafkasl)
- allow socket temporarily


## 0.2.0

### Breaking Changes

- Switch audit policy from explicit deny-list to explicit allow-list with prefix support and `before_deny` fallback ([#10](https://github.com/AnswerDotAI/fastaudit/issues/10))

### New Features

- Add `track_call` for async-aware permissions; pass active calls to `before_deny`/`on_call`; allow asyncio default executor thread ([#11](https://github.com/AnswerDotAI/fastaudit/issues/11))
- Add `audit_state` ([#9](https://github.com/AnswerDotAI/fastaudit/issues/9))


## 0.1.2

### New Features

- Add `fastaudit_safe_native` entry point group to allowlist trusted native modules ([#8](https://github.com/AnswerDotAI/fastaudit/issues/8))


## 0.1.1

### New Features

- Resolve inherited C method modules and allow `__defaults__` setattr ([#7](https://github.com/AnswerDotAI/fastaudit/issues/7))


## 0.1.0

### New Features

- Defer audit hook installation until first `mk_audit`() call ([#6](https://github.com/AnswerDotAI/fastaudit/issues/6))
- More fully exclude Python-level callables from native-call monitoring ([#4](https://github.com/AnswerDotAI/fastaudit/issues/4))
- Install audit hook once at import; move per-policy params into ContextVar-scoped config ([#3](https://github.com/AnswerDotAI/fastaudit/issues/3))
- Support dynamic '.' in allowed roots and audit os.chdir against destination ([#2](https://github.com/AnswerDotAI/fastaudit/issues/2))
- `monitor_calls`=True ([#1](https://github.com/AnswerDotAI/fastaudit/issues/1))
