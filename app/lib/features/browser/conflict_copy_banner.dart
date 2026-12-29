import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/container/remote_vault.dart';
import 'package:pyxis/features/container/synced_vault.dart';

/// Says so when the open vault may lack changes: a sync app left conflict
/// copies in its folder, or another device saved at the same time, or not
/// everything has arrived yet. Also which files are there twice now, because
/// two devices had changed them, or that one in another app could be changed.
class ConflictCopyBanner extends StatefulWidget {
  const ConflictCopyBanner({
    super.key,
    required this.app,
    required this.onMerge,
  });

  final PyxisAppController app;
  final VoidCallback onMerge;

  @override
  State<ConflictCopyBanner> createState() => _ConflictCopyBannerState();
}

class _ConflictCopyBannerState extends State<ConflictCopyBanner>
    with WidgetsBindingObserver {
  int _conflicts = 0;
  int _others = 0;
  bool _hasOtherDevice = false;
  String? _notSynced;
  String? _bothKept;
  bool _isSynced = false;
  bool _needsPermission = false;

  /// The copies that the text is about.
  String _copies = '';

  /// What was dismissed is not said again, unless it is about other copies.
  (String, String)? _hidden;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    unawaited(_look());
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  bool get _isRemote => widget.app.vaultInfo?.remote ?? false;
  bool get _isReadOnly => widget.app.vaultInfo?.readOnly ?? false;

  /// Changes from other devices may have arrived in the meantime.
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && _isSynced) unawaited(_look());
  }

  Future<void> _look() async {
    try {
      final backend = widget.app.backend;
      final status = await backend.syncStatus();
      final copies = await backend.mergeCopies();
      final remote = _isRemote ? await backend.remoteDetails() : null;
      if (!mounted) return;
      setState(() {
        _isSynced = status != null;
        _needsPermission = remote?.needsPermission ?? false;
        _others = status == null ? 0 : status.others.toInt();
        _notSynced = status == null
            ? null
            : describeSync(status, remote: _isRemote);
        _bothKept = status == null ? null : describeBothKept(status.bothKept);
        _hasOtherDevice = copies.any((c) => c.isOtherDevice);
        _copies = [
          for (final c in copies)
            if (!c.isFolder) c.path,
        ].join('\n');
        _conflicts = copies
            .where((c) => !c.isFolder && !c.isOtherDevice)
            .length;
      });
    } catch (e) {
      // Only a hint. The merge screen does the same and shows what is wrong.
      debugPrint('Could not look for conflict copies.');
    }
  }

  @override
  Widget build(BuildContext context) {
    final canMerge = _hasOtherDevice || _conflicts > 0;
    final text = [
      ?_bothKept,
      ?_notSynced,
      if (_isRemote && _others > 0)
        'Other devices changed this vault at the same time, and not all of '
            'those changes are shown here. '
            '${_isReadOnly ? 'Open the vault on a computer' : 'Look for changes again'} '
            'to merge them.',
      if (_needsPermission) kRemoteNeedsPermission,
      if (_hasOtherDevice)
        'Another device changed this vault at the same time. Its changes are '
            'not in here yet.',
      if (_conflicts > 0)
        'Your sync app left '
            '${plural(_conflicts, 'conflict copy', 'conflict copies')} of '
            'this vault. Changes from another device may be missing here.',
    ].join(' ');
    final message = (text, _copies);
    if (text.isEmpty || message == _hidden) return const SizedBox.shrink();
    void hide() => setState(() => _hidden = message);
    final p = PyxisPalette.of(context);
    return Container(
      key: const Key('conflict-copy-banner'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      color: p.accent.withValues(alpha: 0.14),
      child: Row(
        children: [
          Expanded(
            child: Text(text, style: TextStyle(color: p.text, fontSize: 13)),
          ),
          const SizedBox(width: 8),
          if (canMerge)
            FilledButton(
              onPressed: () {
                hide();
                widget.onMerge();
              },
              child: const Text('Merge…'),
            ),
          IconButton(
            icon: const PyxisIcon('x', size: 16),
            tooltip: 'Dismiss',
            onPressed: hide,
          ),
        ],
      ),
    );
  }
}
