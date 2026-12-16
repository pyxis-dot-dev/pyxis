import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// The bar for a long operation (import, grow, archive…): what is
/// happening, how far it is, and how much is done, how fast and about how
/// long is left, so a slow USB stick does not look frozen.
class ProgressPanel extends StatelessWidget {
  const ProgressPanel({super.key, required this.progress, this.onCancel});

  final ProgressState progress;

  /// Shown as a Cancel button while the operation can be stopped.
  final VoidCallback? onCancel;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final detail = progress.detail;
    return Container(
      key: const Key('progress-panel'),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
      color: p.panel,
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(progress.label, style: const TextStyle(fontSize: 13)),
                const SizedBox(height: 6),
                LinearProgressIndicator(
                  value: progress.fraction,
                  minHeight: 6,
                  borderRadius: BorderRadius.circular(3),
                ),
                if (detail != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    detail,
                    key: const Key('progress-detail'),
                    style: TextStyle(fontSize: 12, color: p.muted),
                  ),
                ],
              ],
            ),
          ),
          if (progress.cancellable && onCancel != null) ...[
            const SizedBox(width: 12),
            OutlinedButton(onPressed: onCancel, child: const Text('Cancel')),
          ],
        ],
      ),
    );
  }
}
