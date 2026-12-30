import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/vault_dialogs.dart';
import 'package:pyxis/features/container/remote_vault.dart';

/// From this many vaults on, there is a field to search them.
const int kSearchVaultsFrom = 5;

/// The start screen's vaults on computers and phones: opens, adds, tidies up
/// and removes them. pyxisOS and the TV app have their own.
class VaultManager extends StatefulWidget {
  const VaultManager({super.key, required this.controller});

  final PyxisAppController controller;

  @override
  State<VaultManager> createState() => _VaultManagerState();
}

class _VaultManagerState extends State<VaultManager> {
  final TextEditingController _search = TextEditingController();

  PyxisAppController get _app => widget.controller;
  bool get _isAndroid => _app.platformInfo.platform == 'android';

  /// The phone can only keep vaults in the app's own folder otherwise.
  bool get _canPick => !_isAndroid || _app.platformInfo.vaultsAnywhere;

  /// Whether a vault can be put on the list, and not only be opened.
  bool get _canAdd => _app.settings.rememberLastVault && !_app.listIsLocked;

  @override
  void dispose() {
    _search.dispose();
    super.dispose();
  }

  Future<void> _newVault() async {
    if (!_isAndroid) return _app.pickFolderForNewOrExisting();
    final chosen = await askForNewMobileVault(
      context,
      vaultsAnywhere: _app.platformInfo.vaultsAnywhere,
    );
    if (chosen == null) return;
    await _app.mobileChooseVault(
      name: chosen.name,
      create: true,
      place: chosen.place,
    );
  }

  Future<void> _openRemoteVault() async {
    if (await askForRemoteVault(context)) await _app.pickRemoteVault();
  }

  Future<void> _addVault() async {
    final choice = await showModalBottomSheet<Future<void> Function()>(
      context: context,
      showDragHandle: true,
      isScrollControlled: true,
      builder: (sheet) {
        Widget choice(
          String icon,
          String title,
          String subtitle,
          Future<void> Function() action, {
          Key? key,
        }) => ListTile(
          key: key,
          leading: PyxisIcon(icon, size: 20),
          title: Text(title),
          subtitle: Text(subtitle),
          onTap: () => Navigator.of(sheet).pop(action),
        );
        return SafeArea(
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                choice(
                  'plus',
                  'New vault…',
                  _isAndroid
                      ? 'Choose a name and a password.'
                      : 'In an empty folder that you choose.',
                  _newVault,
                ),
                if (_canPick)
                  choice(
                    'folder',
                    'Existing vault…',
                    _canAdd
                        ? 'Puts it on the list. It is not opened yet.'
                        : 'Opens it. Pyxis does not remember it.',
                    _canAdd ? _app.addExistingVault : _app.pickExistingVault,
                  ),
                if (_isAndroid)
                  choice(
                    'folder-input',
                    'Vault on a server…',
                    'Through another app, for a vault made for a synced folder.',
                    _openRemoteVault,
                    key: const Key('open-remote-vault'),
                  ),
              ],
            ),
          ),
        );
      },
    );
    await choice?.call();
  }

  Future<void> _copyPath(FfiVaultItem vault) async {
    final messenger = ScaffoldMessenger.of(context);
    await _app.secureClipboard.copySensitive(vault.id);
    messenger.showSnackBar(
      const SnackBar(
        content: Text('Path copied. The clipboard is cleared in 30 seconds.'),
      ),
    );
  }

  Future<void> _rename(FfiVaultItem vault) async {
    final label = await askForVaultLabel(context, vault);
    if (label != null) await _app.setVaultLabel(vault.id, label);
  }

  Future<void> _move(FfiVaultItem vault) async {
    if (await confirmMoveVault(context, vault)) await _app.moveVault(vault.id);
  }

  Future<void> _forget(FfiVaultItem vault) async {
    final sure = vault.kind == 'remote'
        ? await confirmForgetRemoteVault(context, vault.name)
        : await confirmForgetVault(context, vault);
    if (sure) await _app.forgetVault(vault.id);
  }

  Future<void> _delete(FfiVaultItem vault) async {
    final typed = await confirmDeleteVault(context, vault);
    if (typed != null) await _app.deleteVault(vault, typed);
  }

  /// What can be done with [vault], besides opening it.
  List<_Action> _actions(FfiVaultItem vault) => [
    if (vault.missing && vault.kind == 'folder')
      (
        label: 'Find it…',
        icon: 'search',
        run: () => _app.locateVault(vault.id),
      ),
    (
      label: vault.pinned ? 'Unpin' : 'Pin to the top',
      icon: 'arrow-up-down',
      run: () => _app.pinVault(vault.id, pinned: !vault.pinned),
    ),
    (label: 'Rename…', icon: 'pencil', run: () => _rename(vault)),
    if (vault.kind == 'folder')
      (
        label: 'Copy path',
        icon: 'copy',
        run: () => _copyPath(vault),
      ),
    if (vault.kind != 'remote' && !vault.missing) ...[
      if (_canPick)
        (label: 'Move…', icon: 'folder-input', run: () => _move(vault)),
    ],
    // One in the app's own folder is always listed.
    if (vault.kind != 'app')
      (label: 'Remove from the list…', icon: 'x', run: () => _forget(vault)),
    if (vault.kind != 'remote' && !vault.missing)
      (label: 'Delete vault…', icon: 'trash-2', run: () => _delete(vault)),
  ];

  /// Without a list there is nothing to choose from first.
  List<Widget> _directButtons({required bool primary}) {
    final p = PyxisPalette.of(context);
    Widget wide(Widget child) => Padding(
      padding: const EdgeInsets.only(bottom: 10),
      child: SizedBox(width: double.infinity, child: child),
    );
    Widget button(String icon, String label, VoidCallback action, bool filled) {
      final pressed = _app.busy ? null : action;
      return filled
          ? FilledButton.icon(
              onPressed: pressed,
              icon: PyxisIcon(icon, size: 18, color: p.onAccent),
              label: Text(label),
            )
          : OutlinedButton.icon(
              onPressed: pressed,
              icon: PyxisIcon(icon, size: 18),
              label: Text(label),
            );
    }

    return [
      if (_canPick)
        wide(
          button(
            'folder',
            'Open vault…',
            _app.pickExistingVault,
            primary && !_isAndroid,
          ),
        ),
      wide(
        button(
          'folder-plus',
          'New vault…',
          _newVault,
          primary && _isAndroid,
        ),
      ),
      if (_isAndroid)
        SizedBox(
          width: double.infinity,
          child: OutlinedButton.icon(
            key: const Key('open-remote-vault'),
            onPressed: _app.busy ? null : _openRemoteVault,
            icon: const PyxisIcon('folder-input', size: 18),
            label: const Text('Open vault on a server…'),
          ),
        ),
    ];
  }

  List<Widget> _list(List<FfiVaultItem> vaults) {
    final p = PyxisPalette.of(context);
    final words = _search.text.trim().toLowerCase();
    final searching = vaults.length >= kSearchVaultsFrom;
    final shown = !searching || words.isEmpty
        ? vaults
        : vaults.where(
            (v) =>
                v.name.toLowerCase().contains(words) ||
                v.folderName.toLowerCase().contains(words) ||
                v.place.toLowerCase().contains(words),
          ).toList();
    return [
      if (searching) ...[
        TextField(
          enableIMEPersonalizedLearning: false,
          key: const Key('search-vaults'),
          controller: _search,
          decoration: const InputDecoration(
            labelText: 'Search vaults',
            prefixIcon: Padding(
              padding: EdgeInsets.all(12),
              child: PyxisIcon('search', size: 16),
            ),
          ),
          onChanged: (_) => setState(() {}),
        ),
        const SizedBox(height: 10),
      ],
      if (shown.isEmpty)
        Padding(
          padding: const EdgeInsets.all(12),
          child: Text('No vault found.', style: TextStyle(color: p.muted)),
        )
      else
        Card(
          clipBehavior: Clip.antiAlias,
          child: Column(
            children: [
              for (final (i, vault) in shown.indexed)
                _VaultTile(
                  key: ValueKey(vault.id),
                  vault: vault,
                  busy: _app.busy,
                  autofocus: i == 0 && !_isAndroid && !searching,
                  actions: _actions(vault),
                  onOpen: () => vault.missing
                      ? _app.locateVault(vault.id)
                      : _app.openKnownVault(vault.id),
                ),
            ],
          ),
        ),
      const SizedBox(height: 14),
      SizedBox(
        width: double.infinity,
        child: OutlinedButton.icon(
          key: const Key('add-vault'),
          onPressed: _app.busy ? null : _addVault,
          icon: const PyxisIcon('plus', size: 18),
          label: const Text('Add vault…'),
        ),
      ),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final vaults = _app.vaultList.vaults;
    return Column(
      children: [
        if (_app.listIsLocked) ...[
          _LockedList(controller: _app),
          const SizedBox(height: 20),
          ..._directButtons(primary: false),
        ] else if (vaults.isNotEmpty)
          ..._list(vaults)
        else if (_app.vaultListLoaded)
          ..._directButtons(primary: true),
        if (_app.progress != null) ...[
          const SizedBox(height: 14),
          RemoteWait(app: _app),
        ],
      ],
    );
  }
}

typedef _Action = ({String label, String icon, Future<void> Function() run});

/// One vault, with a menu that also opens with the right mouse button or by
/// holding the finger on it.
class _VaultTile extends StatefulWidget {
  const _VaultTile({
    super.key,
    required this.vault,
    required this.busy,
    required this.autofocus,
    required this.actions,
    required this.onOpen,
  });

  final FfiVaultItem vault;
  final bool busy;
  final bool autofocus;
  final List<_Action> actions;
  final Future<void> Function() onOpen;

  @override
  State<_VaultTile> createState() => _VaultTileState();
}

class _VaultTileState extends State<_VaultTile> {
  final MenuController _menu = MenuController();
  final FocusNode _button = FocusNode(debugLabel: 'vault actions');

  @override
  void dispose() {
    _button.dispose();
    super.dispose();
  }

  /// Without a position it would open at the other end of the row.
  void _openAtButton() {
    final size = context.size;
    _menu.open(
      position: size == null
          ? null
          : Offset(size.width - 48, size.height / 2 + 20),
    );
  }

  String get _where {
    final vault = widget.vault;
    if (vault.kind == 'remote') return 'On a server';
    if (vault.missing) return 'Not found. Is its drive connected?';
    return vault.place;
  }

  /// Said in words, so that it doesn't depend on colors or icons.
  String get _notes {
    final vault = widget.vault;
    return [
      if (vault.name != vault.folderName && vault.kind != 'remote')
        'Folder "${vault.folderName}"',
      if (vault.last) 'Last opened',
      if (vault.synced && vault.kind != 'remote') 'Synced',
      if (vault.requiresKeyfile) 'Needs its keyfile',
      if (vault.quickUnlock) 'Quick unlock',
    ].join(' · ');
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final vault = widget.vault;
    final small = TextStyle(color: p.muted, fontSize: 12);
    return MenuAnchor(
      controller: _menu,
      childFocusNode: _button,
      menuChildren: [
        for (final (i, action) in widget.actions.indexed)
          MenuItemButton(
            autofocus: i == 0,
            leadingIcon: PyxisIcon(action.icon, size: 16),
            onPressed: widget.busy ? null : () => unawaited(action.run()),
            child: Text(action.label),
          ),
      ],
      child: GestureDetector(
        onSecondaryTapUp: widget.busy
            ? null
            : (tap) => _menu.open(position: tap.localPosition),
        child: ListTile(
          autofocus: widget.autofocus,
          enabled: !widget.busy,
          leading: PyxisIcon(
            vault.missing ? 'search' : 'lock',
            size: 18,
            color: vault.missing ? p.warning : null,
          ),
          title: Row(
            children: [
              Flexible(
                child: Text(vault.name, overflow: TextOverflow.ellipsis),
              ),
              if (vault.pinned) ...[
                const SizedBox(width: 6),
                Icon(
                  Icons.push_pin_outlined,
                  size: 14,
                  color: p.muted,
                  semanticLabel: 'Pinned',
                ),
              ],
            ],
          ),
          subtitle: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (_where.isNotEmpty)
                Text(
                  _where,
                  overflow: vault.missing ? null : TextOverflow.ellipsis,
                  style: vault.missing
                      ? small.copyWith(color: p.warning)
                      : small,
                ),
              if (_notes.isNotEmpty) Text(_notes, style: small),
            ],
          ),
          trailing: IconButton(
            key: Key('vault-actions-${vault.id}'),
            focusNode: _button,
            icon: const Icon(Icons.more_vert, size: 20),
            tooltip: 'More actions',
            onPressed: widget.busy
                ? null
                : () => _menu.isOpen ? _menu.close() : _openAtButton(),
          ),
          onTap: () => unawaited(widget.onOpen()),
          onLongPress: _openAtButton,
        ),
      ),
    );
  }
}

/// Asks for the password of the list.
class _LockedList extends StatefulWidget {
  const _LockedList({required this.controller});

  final PyxisAppController controller;

  @override
  State<_LockedList> createState() => _LockedListState();
}

class _LockedListState extends State<_LockedList> {
  final TextEditingController _password = TextEditingController();
  final FocusNode _focus = FocusNode(debugLabel: 'list password');
  bool _obscure = true;

  @override
  void dispose() {
    _password.clear();
    _password.dispose();
    _focus.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final password = _password.text;
    if (password.isEmpty || widget.controller.busy) return;
    // Whatever comes of it, it must not stay on the screen.
    _password.clear();
    final done = await widget.controller.unlockList(password);
    if (done || !mounted) return;
    // The field was disabled meanwhile, which drops its focus.
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted && _focus.canRequestFocus) _focus.requestFocus();
    });
    WidgetsBinding.instance.scheduleFrame();
  }

  Future<void> _reset() async {
    if (await confirmResetList(context)) await widget.controller.resetList();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final app = widget.controller;
    final quick = app.listQuickStatus;
    return Card(
      key: const Key('locked-list'),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                PyxisIcon('lock', size: 18, color: p.muted),
                const SizedBox(width: 8),
                const Expanded(
                  child: Text(
                    'Your list of vaults is locked',
                    style: TextStyle(fontWeight: FontWeight.w600),
                  ),
                ),
              ],
            ),
            if (quick != null && quick.message.isNotEmpty) ...[
              const SizedBox(height: 8),
              Text(
                quick.message,
                style: TextStyle(color: p.muted, fontSize: 12),
              ),
            ],
            if (quick != null && quick.allowed) ...[
              const SizedBox(height: 12),
              FilledButton.icon(
                onPressed: app.busy ? null : app.unlockListWithBiometrics,
                icon: PyxisIcon('fingerprint', size: 18, color: p.onAccent),
                label: const Text('Unlock list with fingerprint'),
              ),
            ],
            const SizedBox(height: 12),
            TextField(
              enableIMEPersonalizedLearning: false,
              enableSuggestions: false,
              autocorrect: false,
              key: const Key('list-password'),
              controller: _password,
              focusNode: _focus,
              autofocus: quick == null || !quick.allowed,
              obscureText: _obscure,
              enabled: !app.busy,
              decoration: InputDecoration(
                labelText: 'Password of the list',
                suffixIcon: IconButton(
                  icon: PyxisIcon(_obscure ? 'eye' : 'eye-off', size: 18),
                  tooltip: _obscure ? 'Show password' : 'Hide password',
                  onPressed: () => setState(() => _obscure = !_obscure),
                ),
              ),
              onSubmitted: (_) => _submit(),
            ),
            const SizedBox(height: 12),
            OutlinedButton(
              onPressed: app.busy ? null : _submit,
              child: Text(app.busy ? 'Checking…' : 'Unlock list'),
            ),
            TextButton(
              onPressed: app.busy ? null : _reset,
              child: const Text('Forgot it?'),
            ),
          ],
        ),
      ),
    );
  }
}
