# T9 performance checks

Install real GUI dependencies first (`npm install` in gui). These fixtures are
local test tools, not included in the production Vite entry point.

## Renderer scrolling and motion

1. Run `npm run dev` in gui, open http://127.0.0.1:1420/benchmark.html in a
   foreground browser at 60 Hz or higher, and leave the window visible.
2. Select **Run 5-second scroll benchmark**. It renders the real Devices view
   using a 500-device in-memory fixture and reports mean FPS, p95 frame time,
   and maximum simultaneously rendered rows. Repeat three times. Target 60
   FPS on a 60-Hz display (frame interval approximately 16.7 ms).
3. Select **Simulate new device and alert** to check row exit/entry and
   alert slide-in. Enable OS reduced motion and repeat: movement should stop.
4. Test sorting, filters, detail drawer, trust and acknowledgement with this
   fixture. The benchmark's mount-to-paint estimate is renderer-only; it is
   not a native cold-start measurement.

## Native runtime budgets (Windows)

1. In gui, run `node benchmarks/mock-daemon.mjs` (Node 24+), then build the
   real native app with `npm run tauri -- build --no-bundle`. The read-only
   mock server is bound to loopback with a fixed fixture-only token. It never
   starts discovery or uses real data.
2. Measure cold creation of the native process through the first interactive
   Overview render (e.g. a 60-Hz screen recording synchronized to process
   launch). Close the app between three trials; report the median and worst.
   The target is below 1 second. Do not count the development compiler.
3. In Settings connect to http://127.0.0.1:18780, token
   `netguard-local-benchmark`, and confirm 500 devices. Wait until stable,
   then run `powershell -File benchmarks/measure-idle.ps1 -AppProcessId PID`
   with the native application's PID from Task Manager. Repeat three times
   while the real window is idle. It samples the process tree, including
   WebView child processes, and reports normalized host CPU and summed
   working-set MiB (shared pages may be counted twice). Targets: <2% CPU and
   <150 MB working set. Use the same host/display for comparisons.
4. In native Devices, capture scroll frame pacing using the WebView2
   performance profiler while interacting with the same 500-device
   dataset. The browser benchmark is useful for renderer regressions but
   does not establish native WebView frame pacing or memory.
5. Record observed measurements, machine/OS, display refresh rate and
   sample method in PROGRESS.md. Report failed budgets as failed; do not
   substitute estimates. Stop the mock daemon and forget the fixture token.

Run `node benchmarks/offline-check.mjs` for dependency-free model assertions.
These are not a substitute for Vitest, Svelte type checking, or native profiling.
