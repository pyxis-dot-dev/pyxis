import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// Stays up after another program (a sync app) replaced the open vault's
/// files: offers to keep the version that is open here, then to lock.
class VaultReplacedBanner extends StatelessWidget {
  const VaultReplacedBanner({super.key, required this.app});

  final PyxisAppController app;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final kept = app.keptVersionPath;
    return Container(
      key: const Key('vault-replaced-banner'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: p.warning.withValues(alpha: 0.14),
        border: Border(
          bottom: BorderSide(color: p.warning.withValues(alpha: 0.45)),
        ),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              PyxisIcon('info', size: 18, color: p.warning),
              const SizedBox(width: 10),
              Expanded(
                child: Text(
                  kept == null
                      ? 'Another program, probably a sync app, replaced this '
                            "vault's files while it was open. Nothing more can "
                            'be saved here. The version you see is only open '
                            'here and is gone once you lock the vault, unless '
                            'you keep it as a copy.'
                      : 'Your version was saved as a new vault: $kept. Lock '
                            'this vault and unlock it again to see the version '
                            'that replaced it.',
                  style: TextStyle(color: p.text, fontSize: 13),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Wrap(
            spacing: 8,
            runSpacing: 8,
            children: [
              if (kept == null) ...[
                FilledButton(
                  key: const Key('vault-replaced-keep'),
                  onPressed: app.busy ? null : app.keepOpenVersion,
                  child: const Text('Keep my version as a copy'),
                ),
                if (app.platformInfo.folderPicker)
                  OutlinedButton(
                    key: const Key('vault-replaced-keep-elsewhere'),
                    onPressed: app.busy
                        ? null
                        : () => app.keepOpenVersion(choosePlace: true),
                    child: const Text('Choose where to keep it…'),
                  ),
              ],
              OutlinedButton(
                key: const Key('vault-replaced-lock'),
                onPressed: app.busy ? null : app.lockVault,
                child: const Text('Lock vault'),
              ),
            ],
          ),
        ],
      ),
    );
  }
}
