import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// Says so when a sync app left conflict copies in the folder of the vault
/// that was just unlocked: they hold changes this vault does not have.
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

class _ConflictCopyBannerState extends State<ConflictCopyBanner> {
  int _count = 0;

  @override
  void initState() {
    super.initState();
    unawaited(_look());
  }

  Future<void> _look() async {
    try {
      final copies = await widget.app.backend.mergeCopies();
      final conflicts = copies.where((c) => !c.isFolder).length;
      if (mounted) setState(() => _count = conflicts);
    } catch (e) {
      // Only a hint. The merge screen does the same and shows what is wrong.
      debugPrint('Could not look for conflict copies.');
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_count == 0) return const SizedBox.shrink();
    final p = PyxisPalette.of(context);
    return Container(
      key: const Key('conflict-copy-banner'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      color: p.accent.withValues(alpha: 0.14),
      child: Row(
        children: [
          Expanded(
            child: Text(
              'Your sync app left ${plural(_count, 'conflict copy', 'conflict copies')} '
              'of this vault. Changes from another device may be missing here.',
              style: TextStyle(color: p.text, fontSize: 13),
            ),
          ),
          const SizedBox(width: 8),
          FilledButton(
            onPressed: () {
              setState(() => _count = 0);
              widget.onMerge();
            },
            child: const Text('Merge…'),
          ),
          IconButton(
            icon: const PyxisIcon('x', size: 16),
            tooltip: 'Dismiss',
            onPressed: () => setState(() => _count = 0),
          ),
        ],
      ),
    );
  }
}
