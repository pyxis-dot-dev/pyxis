import 'dart:async';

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
  final List<String> _log = [];
  int _worstMs = 0;
  int _waitingMs = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_poll());
  }

  Future<void> _poll() async {
    try {
      final FfiMainThreadLag lag = await widget.app.backend.diagPing();
      if (!mounted) return;
      setState(() {
        final worst = lag.worstMs.toInt();
        if (worst > _worstMs) _worstMs = worst;
        _waitingMs = lag.waitingMs.toInt();
        for (final event in lag.events) {
          _log.add(event);
        }
        if (worst > 0) {
          _log.add('Main-thread probe worst delay: ${worst}ms');
        }
      });
    } catch (_) {}
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        title: const Text('Diagnostics'),
        actions: [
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
            const Text(
              'Timings and app lifecycle events only. No vault paths, filenames, or secrets are ever logged.',
              style: TextStyle(color: PyxisColors.muted, fontSize: 13),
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
                        const Text(
                          'Peak main-thread lag',
                          style: TextStyle(color: PyxisColors.muted, fontSize: 12),
                        ),
                        const SizedBox(height: 4),
                        Text(
                          '${_worstMs}ms',
                          style: const TextStyle(
                            fontSize: 20,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                      ],
                    ),
                    Column(
                      children: [
                        const Text(
                          'Pending wait',
                          style: TextStyle(color: PyxisColors.muted, fontSize: 12),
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
                  color: PyxisColors.panel,
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: PyxisColors.line),
                ),
                child: _log.isEmpty
                    ? const Text(
                        'No lifecycle events recorded yet.',
                        style: TextStyle(color: PyxisColors.muted),
                      )
                    : ListView.builder(
                        itemCount: _log.length,
                        itemBuilder: (_, idx) => Padding(
                          padding: const EdgeInsets.symmetric(vertical: 2),
                          child: SelectableText(
                            _log[idx],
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
