import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';

/// Says that parts of the open vault were damaged, because the disk may be
/// failing.
class VaultRepairedBanner extends StatelessWidget {
  const VaultRepairedBanner({super.key, required this.app});

  final PyxisAppController app;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final pages = app.repairedPages;
    final lost = app.lostPages;
    return Container(
      key: const Key('vault-repaired-banner'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: p.warning.withValues(alpha: 0.14),
        border: Border(
          bottom: BorderSide(color: p.warning.withValues(alpha: 0.45)),
        ),
      ),
      child: Row(
        children: [
          PyxisIcon('info', size: 18, color: p.warning),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              [
                'Parts of this vault were damaged on the disk.',
                if (pages > 0) '${plural(pages, 'page')} repaired.',
                if (lost > 0)
                  '${plural(lost, 'page')} could not be repaired: run the '
                      'integrity check in Vault Info & Maintenance.',
                'The disk may be failing, so make a backup.',
              ].join(' '),
              style: TextStyle(color: p.text, fontSize: 13),
            ),
          ),
          const SizedBox(width: 10),
          OutlinedButton(
            key: const Key('vault-repaired-dismiss'),
            onPressed: app.dismissRepairs,
            child: const Text('OK'),
          ),
        ],
      ),
    );
  }
}
