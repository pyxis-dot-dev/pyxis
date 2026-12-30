import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';

/// Turns the repair data of the open vault on and off, and repairs the vault
/// with it.
class ProtectionCard extends StatefulWidget {
  const ProtectionCard({
    super.key,
    required this.app,
    required this.protection,
    required this.onDone,
  });

  final PyxisAppController app;
  final FfiProtection protection;
  final Future<void> Function() onDone;

  @override
  State<ProtectionCard> createState() => _ProtectionCardState();
}

class _ProtectionCardState extends State<ProtectionCard> {
  bool _busy = false;
  String? _done;
  PyxisUiError? _error;

  PyxisAppController get _app => widget.app;

  Future<void> _run(Future<String> Function() what) async {
    _app.clearProgress();
    setState(() {
      _busy = true;
      _done = null;
      _error = null;
    });
    final release = _app.autoLock.beginHold();
    try {
      final done = await what();
      if (!mounted) return;
      setState(() => _done = done);
      await widget.onDone();
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (error.code != 'cancelled' && mounted) setState(() => _error = error);
    } finally {
      release();
      _app.clearProgress();
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<String> _protect() async {
    final wasOn = widget.protection.isOn;
    final result = await _app.backend.protectVault();
    // What it says is said here.
    _app.dismissRepairs();
    final pages = result.pages.toInt();
    final lost = result.lost.toInt();
    return [
      if (pages > 0) 'Repaired ${plural(pages, 'damaged page')}.',
      if (lost > 0)
        '${plural(lost, 'damaged page')} could not be repaired. Run the '
            'integrity check to see if a file is affected.',
      if (pages == 0 && lost == 0)
        wasOn ? 'Nothing is damaged.' : 'The vault is protected now.',
    ].join(' ');
  }

  Future<String> _unprotect() async {
    await _app.backend.unprotectVault();
    return 'The repair data is deleted.';
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final protection = widget.protection;
    final isOn = protection.isOn;
    final muted = TextStyle(color: p.muted, fontSize: 13);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Repair data',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 6),
            Text(
              'With it, Pyxis can repair the vault when the disk damages or '
              'loses parts of it. It takes about 7% more space, in a file '
              'next to the vault. It is no backup: if the disk breaks or gets '
              'lost, both are gone.',
              style: muted,
            ),
            if (isOn) ...[
              const SizedBox(height: 8),
              Text(
                key: const Key('protection-state'),
                [
                  'On, ${formatSize(protection.bytes.toInt())}.',
                  if (protection.problem case final problem?)
                    'It could not be brought up to date: $problem'
                  else if (protection.upToDate)
                    'It is up to date.'
                  else
                    'It is brought up to date while you leave the vault alone.',
                ].join(' '),
                style: TextStyle(
                  color: protection.problem == null ? p.success : p.warning,
                  fontSize: 13,
                ),
              ),
            ],
            const SizedBox(height: 12),
            if (_busy)
              ListenableBuilder(
                listenable: _app,
                builder: (context, _) {
                  final progress = _app.progress;
                  if (progress == null) return const LinearProgressIndicator();
                  return ProgressPanel(
                    progress: progress,
                    onCancel: _app.cancelOperation,
                  );
                },
              )
            else
              Wrap(
                spacing: 10,
                runSpacing: 10,
                children: [
                  OutlinedButton(
                    key: const Key('protect-vault'),
                    onPressed: () => unawaited(_run(_protect)),
                    child: Text(isOn ? 'Check and repair' : 'Protect this vault'),
                  ),
                  if (isOn)
                    TextButton(
                      key: const Key('unprotect-vault'),
                      onPressed: () => unawaited(_run(_unprotect)),
                      child: const Text('Turn off'),
                    ),
                ],
              ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              PyxisErrorBanner(
                error: _error!,
                onDismiss: () => setState(() => _error = null),
              ),
            ],
            if (_done != null) ...[
              const SizedBox(height: 12),
              Text(_done!, style: TextStyle(color: p.text, fontSize: 13)),
            ],
          ],
        ),
      ),
    );
  }
}
