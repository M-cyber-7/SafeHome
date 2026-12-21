# SafeHome / netguard-lan

- Read PROJECT.md section 0.2 and the section for your task only, including its named references.
- Find headings first. Avoid large dumps. Do one assigned task and stop.
- Work autonomously. Choose simple, secure defaults and record assumptions in README.md.
- After Phase 0 freeze models, config, docs/API.md, evaluate(), Scanner, Notifier and SQL schema.
  If unavoidable, minimize changes, record a Decision in PROGRESS.md and update tests and docs.
- No fake implementations, TODOs, empty bodies or dead code. Document omitted optional features.
- Keep tests offline and unprivileged with demo data, mock transports, sockets and temporary DBs.
- Never use shell=True, eval, exec or pickle. Validate subprocess argument lists.
- Use parameterized SQL. Sanitize network input on ingestion and escape it for each output.
- Run scoped checks first. Finish with ruff check ., ruff format --check .,
  mypy --strict src/netguard and pytest. Never weaken tests to pass.
- After two failed attempts record the blocker and attempts in PROGRESS.md and stop.
- On success update PROGRESS.md per section 0.3, commit "<task-id>: <summary>" and stop.
