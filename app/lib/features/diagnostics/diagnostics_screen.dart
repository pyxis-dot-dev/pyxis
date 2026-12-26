import 'dart:async';

import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// Main-thread responsiveness & lifecycle diagnostics log (timings only; never
/// records vault names, paths, or secrets).
class DiagnosticsScreen extends StatefulWidget {
  const DiagnosticsScreen({super.key, required this.app});

  final PyxisAppController app;

  @override
  State<DiagnosticsScreen> createState() => _DiagnosticsScreenState();
}

class _DiagnosticsScreenState extends State<DiagnosticsScreen> {
  static const int _maxHistory = 500;
  static final List<String> _sessionLog = <String>[];
  static int _sessionWorstMs = 0;

  int _waitingMs = 0;
  int _lastFrameMs = 0;

  @override
  void initState() {
    super.initState();
    SchedulerBinding.instance.addTimingsCallback(_onFrameTimings);
    unawaited(_poll());
  }

  @override
  void dispose() {
    SchedulerBinding.instance.removeTimingsCallback(_onFrameTimings);
    super.dispose();
  }

  void _appendLog(String line) {
    _sessionLog.add(line);
    if (_sessionLog.length > _maxHistory) {
      _sessionLog.removeRange(0, _sessionLog.length - _maxHistory);
    }
  }

  void _onFrameTimings(List<FrameTiming> timings) {
    var updated = false;
    for (final t in timings) {
      final totalMs = t.totalSpan.inMilliseconds;
      _lastFrameMs = totalMs;
      if (totalMs >= 50) {
        if (totalMs > _sessionWorstMs) {
          _sessionWorstMs = totalMs;
        }
        _appendLog(
          'UI frame jank: ${totalMs}ms (build ${t.buildDuration.inMilliseconds}ms, raster ${t.rasterDuration.inMilliseconds}ms)',
        );
        updated = true;
      }
    }
    if (updated && mounted) setState(() {});
  }

  Future<void> _poll() async {
    final sw = Stopwatch()..start();
    try {
      final FfiMainThreadLag lag = await widget.app.backend.diagPing();
      sw.stop();
      if (!mounted) return;
      setState(() {
        final worst = lag.worstMs.toInt();
        final pingMs = sw.elapsedMilliseconds;
        if (worst > _sessionWorstMs) _sessionWorstMs = worst;
        _waitingMs = lag.waitingMs.toInt();
        for (final event in lag.events) {
          _appendLog(event);
        }
        if (worst > 0) {
          _appendLog('Main-thread probe worst delay: ${worst}ms');
        } else {
          _appendLog('Diagnostics ping: ${pingMs}ms');
        }
      });
    } catch (_) {}
  }

  Future<void> _copyLog() async {
    final buf = StringBuffer()
      ..writeln('Pyxis Diagnostics (${widget.app.appInfo.version})')
      ..writeln('Peak main-thread lag: ${_sessionWorstMs}ms')
      ..writeln('Last frame time: ${_lastFrameMs}ms')
      ..writeln('Pending wait: ${_waitingMs}ms')
      ..writeln('---');
    for (final line in _sessionLog) {
      buf.writeln(line);
    }
    await Clipboard.setData(ClipboardData(text: buf.toString()));
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        const SnackBar(
          content: Text('Diagnostics log copied to clipboard.'),
          duration: Duration(seconds: 2),
        ),
      );
  }

  void _clearLog() {
    setState(() {
      _sessionLog.clear();
      _sessionWorstMs = 0;
      _lastFrameMs = 0;
      _waitingMs = 0;
    });
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Scaffold(
      appBar: AppBar(
        title: const Text('Diagnostics'),
        actions: [
          IconButton(
            icon: const PyxisIcon('copy', size: 18),
            tooltip: 'Copy log',
            onPressed: _copyLog,
          ),
          IconButton(
            icon: const PyxisIcon('trash-2', size: 18),
            tooltip: 'Clear log',
            onPressed: _sessionLog.isEmpty ? null : _clearLog,
          ),
          IconButton(
            icon: const PyxisIcon('rotate-cw', size: 18),
            tooltip: 'Refresh',
            onPressed: _poll,
          ),
        ],
      ),
      body: Padding(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'Timings and app lifecycle events only. No vault paths, filenames, or secrets are ever logged.',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
            const SizedBox(height: 14),
            Card(
              child: Padding(
                padding: const EdgeInsets.all(14),
                child: Row(
                  mainAxisAlignment: MainAxisAlignment.spaceAround,
                  children: [
                    Column(
                      children: [
                        Text(
                          'Peak main-thread lag',
                          style: TextStyle(color: p.muted, fontSize: 12),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          '${_sessionWorstMs}ms',
                          style: const TextStyle(
                            fontSize: 20,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                    Column(
                      children: [
                        Text(
                          'Pending wait',
                          style: TextStyle(color: p.muted, fontSize: 12),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          '${_waitingMs}ms',
                          style: const TextStyle(
                            fontSize: 20,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
            const Text(
              'Lifecycle log',
              style: TextStyle(fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            Expanded(
              child: Container(
                width: double.infinity,
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: p.panel,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: p.line),
                ),
                child: _sessionLog.isEmpty
                    ? Text(
                        'No lifecycle events recorded yet.',
                        style: TextStyle(color: p.muted),
                      )
                    : ListView.builder(
                        itemCount: _sessionLog.length,
                        itemBuilder: (_, idx) => Padding(
                          padding: const EdgeInsets.symmetric(vertical: 2),
                          child: SelectableText(
                            _sessionLog[idx],
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 12,
                            ),
                          ),
                        ),
                      ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
