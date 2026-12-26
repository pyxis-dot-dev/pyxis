import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';

/// Says what is needed for a vault in another app. Whether to choose one now.
Future<bool> askForRemoteVault(BuildContext context) async {
  final chosen = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: const Text('Open a vault on a server'),
      content: const SingleChildScrollView(
        child: Text(
          'Pyxis itself never goes online. It reads the vault through another '
          'app that connects to your server and shows its folders in '
          'Android\'s file picker, such as SFTP-SAF from F-Droid.\n\n'
          '1. Set up your server in that app.\n'
          '2. Choose the vault\'s folder there: the one with vault.pxh in it. '
          'The menu at the top left of the file picker lists your server.\n\n'
          'Only vaults made "For a synced folder" work. You can look at '
          'everything, but not change it. Only what you open is downloaded, '
          'and it stays encrypted on this phone.',
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Choose folder…'),
        ),
      ],
    ),
  );
  return chosen ?? false;
}

/// Whether to take the vault [name] off the list.
Future<bool> confirmForgetRemoteVault(BuildContext context, String name) async {
  final confirmed = await showDialog<bool>(
    context: context,
    builder: (ctx) => AlertDialog(
      title: Text('Remove "$name" from the list?'),
      content: const Text(
        'Deletes what Pyxis has downloaded of this vault. The vault itself '
        'stays on the server, and you can add it again.',
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.of(ctx).pop(false),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: () => Navigator.of(ctx).pop(true),
          child: const Text('Remove'),
        ),
      ],
    ),
  );
  return confirmed ?? false;
}

/// While Pyxis waits for the other app: how far it is, and a way out.
class RemoteWait extends StatelessWidget {
  const RemoteWait({super.key, required this.app});

  final PyxisAppController app;

  @override
  Widget build(BuildContext context) {
    final progress = app.progress;
    if (progress == null) {
      return TextButton(
        key: const Key('remote-cancel'),
        onPressed: app.cancelOperation,
        child: const Text('Cancel'),
      );
    }
    return ProgressPanel(progress: progress, onCancel: app.cancelOperation);
  }
}

/// About the open vault, which is in another app.
class RemoteVaultCard extends StatefulWidget {
  const RemoteVaultCard({super.key, required this.app});

  final PyxisAppController app;

  @override
  State<RemoteVaultCard> createState() => _RemoteVaultCardState();
}

class _RemoteVaultCardState extends State<RemoteVaultCard> {
  FfiRemoteDetails? _details;
  bool _busy = false;
  PyxisUiError? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_do(() async {}));
  }

  Future<void> _do(Future<void> Function() action) async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await action();
      final details = await widget.app.backend.remoteDetails();
      if (mounted) setState(() => _details = details);
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final cached = _details?.cachedBytes.toInt();
    return Card(
      key: const Key('remote-vault-card'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'On a server',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 6),
            Text(
              'Pyxis reads this vault through another app, and downloads only '
              'what you open. To add or change files, or to check the vault, '
              'open it on a computer.',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
            if (_error != null) ...[
              const SizedBox(height: 12),
              PyxisErrorBanner(error: _error!),
            ],
            if (cached != null) ...[
              const SizedBox(height: 12),
              Text(
                'Downloaded to this phone, encrypted: ${formatSize(cached)}',
                style: const TextStyle(fontSize: 13),
              ),
              const SizedBox(height: 12),
              OutlinedButton(
                key: const Key('clear-remote-cache'),
                onPressed: _busy || cached == 0
                    ? null
                    : () => unawaited(
                        _do(widget.app.backend.clearRemoteCache),
                      ),
                child: const Text('Delete what was downloaded'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}
