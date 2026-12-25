import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';

/// Deletes what a vault for a synced folder does not need any more, without
/// waiting a month for the other devices.
class CleanupCard extends StatefulWidget {
  const CleanupCard({super.key, required this.app, required this.onDone});

  final PyxisAppController app;
  final VoidCallback onDone;

  @override
  State<CleanupCard> createState() => _CleanupCardState();
}

class _CleanupCardState extends State<CleanupCard> {
  FfiCleanupDetails? _details;
  bool _loaded = false;
  bool _busy = false;
  bool _done = false;
  PyxisUiError? _error;

  PyxisAppController get _app => widget.app;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() async {
    try {
      final details = await _app.backend.cleanupDetails();
      if (!mounted) return;
      setState(() {
        _details = details;
        _loaded = true;
      });
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    }
  }

  Future<void> _ask() async {
    setState(() => _error = null);
    // Something may have been deleted, or have arrived, since it was loaded.
    await _load();
    final details = _details;
    if (!mounted || _error != null || details == null) return;
    final dropUnread = await showDialog<bool>(
      context: context,
      builder: (_) => _CleanupDialog(details: details),
    );
    if (dropUnread != null && mounted) await _cleanUp(dropUnread: dropUnread);
  }

  Future<void> _cleanUp({required bool dropUnread}) async {
    setState(() {
      _busy = true;
      _done = false;
    });
    _app.autoLock.beginHold();
    try {
      await _app.backend.cleanUp(dropUnread: dropUnread);
      if (!mounted) return;
      setState(() => _done = true);
      await _load();
      widget.onDone();
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (error.code != 'cancelled' && mounted) setState(() => _error = error);
    } finally {
      _app.autoLock.endHold();
      _app.clearProgress();
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final details = _details;
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Clean up',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 6),
            Text(
              'What was deleted or replaced stays in the folder for a month, '
              'until all your devices have the changes. Then Pyxis deletes it '
              'by itself.',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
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
              OutlinedButton(
                key: const Key('clean-up'),
                onPressed: details == null ? null : () => unawaited(_ask()),
                child: Text(switch (details) {
                  null when _loaded => 'Clean up now (nothing to delete)',
                  null => 'Clean up now…',
                  final d => 'Clean up now (save ${formatSize(_saved(d))})…',
                }),
              ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              PyxisErrorBanner(
                error: _error!,
                onDismiss: () => setState(() => _error = null),
              ),
            ],
            if (_done) ...[
              const SizedBox(height: 12),
              Text(
                'Cleaned up. Your sync app now uploads what is new.',
                style: TextStyle(color: p.success, fontSize: 13),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

int _saved(FfiCleanupDetails details) {
  final saved = details.currentBytes - details.proposedBytes;
  return saved < BigInt.zero ? 0 : saved.toInt();
}

/// Gives back whether to delete what can't be read as well, or null if nothing
/// is to be done.
class _CleanupDialog extends StatefulWidget {
  const _CleanupDialog({required this.details});

  final FfiCleanupDetails details;

  @override
  State<_CleanupDialog> createState() => _CleanupDialogState();
}

class _CleanupDialogState extends State<_CleanupDialog> {
  bool _dropUnread = false;

  @override
  Widget build(BuildContext context) {
    final details = widget.details;
    final unread = details.unread.toInt();
    return AlertDialog(
      title: const Text('Clean up now?'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              'The vault\'s files shrink from '
              '${formatSize(details.currentBytes.toInt())} to about '
              '${formatSize(details.proposedBytes.toInt())}. About '
              '${formatSize(details.writtenBytes.toInt())} of that is new and '
              'has to be uploaded.',
            ),
            const SizedBox(height: 10),
            const Text(
              'Do this when all your devices have synced everything and the '
              'vault is locked on the others. Then keep this device connected '
              'until your sync app has finished: until then, it may have the '
              'only complete copy. Deleted files can\'t be recovered '
              'afterwards.',
            ),
            if (unread > 0)
              CheckboxListTile(
                key: const Key('drop-unread'),
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                value: _dropUnread,
                onChanged: (v) => setState(() => _dropUnread = v ?? false),
                title: Text(
                  'Also delete ${plural(unread, 'saved change')} that could '
                  'not be read for a month',
                ),
                subtitle: const Text(
                  'Damaged, or never completely uploaded. Not if a device '
                  'may still be uploading: files can get lost, also some that '
                  'nobody has changed.',
                  style: TextStyle(fontSize: 12),
                ),
              ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(context).pop(),
          child: const Text('Cancel'),
        ),
        FilledButton(
          key: const Key('clean-up-confirm'),
          onPressed: () => Navigator.of(context).pop(_dropUnread),
          child: const Text('Clean up'),
        ),
      ],
    );
  }
}
