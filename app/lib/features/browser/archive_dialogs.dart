import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';
import 'package:pyxis/features/browser/vault_tree.dart';

String _leafOf(String path) {
  final idx = path.lastIndexOf('/');
  return idx >= 0 ? path.substring(idx + 1) : path;
}

String _formatLabel(FfiArchiveFormat fmt) => switch (fmt) {
  FfiArchiveFormat.zip => 'ZIP',
  FfiArchiveFormat.sevenZ => '7z',
  FfiArchiveFormat.rar => 'RAR',
};

String _formatExt(FfiArchiveFormat fmt) => switch (fmt) {
  FfiArchiveFormat.zip => 'zip',
  FfiArchiveFormat.sevenZ => '7z',
  FfiArchiveFormat.rar => 'rar',
};

String _suggestedArchiveBase(BrowserController browser) {
  final selected = browser.selectedItems;
  if (selected.length == 1) {
    final name = selected.first.name;
    if (!selected.first.isFolder) {
      final dot = name.lastIndexOf('.');
      if (dot > 0) return name.substring(0, dot);
    }
    return name;
  }
  if (browser.currentFolder.isNotEmpty) {
    return _leafOf(browser.currentFolder);
  }
  return 'archive';
}

/// Opens the in-vault "Compress" dialog for the currently selected files/folders.
Future<void> showCompressDialog(
  BuildContext context,
  BrowserController browser,
) async {
  final refs = browser.selectedItemRefs();
  if (refs.isEmpty) return;

  await showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _CompressDialog(browser: browser, items: refs),
  );
}

class _CompressDialog extends StatefulWidget {
  const _CompressDialog({required this.browser, required this.items});

  final BrowserController browser;
  final List<FfiItemRef> items;

  @override
  State<_CompressDialog> createState() => _CompressDialogState();
}

class _CompressDialogState extends State<_CompressDialog> {
  late final TextEditingController _nameCtrl;
  final TextEditingController _passCtrl = TextEditingController();
  final TextEditingController _confirmCtrl = TextEditingController();

  FfiArchiveFormat _format = FfiArchiveFormat.sevenZ;
  FfiCompressionLevel _level = FfiCompressionLevel.normal;
  bool _obscure = true;
  bool _encryptHeaders = true;
  bool _deleteOriginals = false;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _nameCtrl = TextEditingController(
      text: _suggestedArchiveBase(widget.browser),
    );
  }

  @override
  void dispose() {
    _passCtrl.clear();
    _confirmCtrl.clear();
    _nameCtrl.dispose();
    _passCtrl.dispose();
    _confirmCtrl.dispose();
    super.dispose();
  }

  Future<void> _submit() async {
    final name = _nameCtrl.text.trim();
    if (name.isEmpty) {
      setState(() => _error = 'Enter a name for the archive.');
      return;
    }
    final pw = _passCtrl.text;
    final confirm = _confirmCtrl.text;
    if (pw.isNotEmpty && pw != confirm) {
      setState(() => _error = 'Passwords do not match.');
      return;
    }

    setState(() {
      _busy = true;
      _error = null;
    });

    try {
      await widget.browser.createArchive(
        FfiCreateArchiveRequest(
          items: widget.items,
          destFolder: widget.browser.currentFolder,
          archiveName: name,
          format: _format,
          level: _level,
          password: pw.isEmpty ? null : pw,
          encryptHeaders: _encryptHeaders,
          deleteOriginals: _deleteOriginals,
        ),
      );
      _passCtrl.clear();
      _confirmCtrl.clear();
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
          _busy = false;
          _error = PyxisUiError.from(e).message;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final hasPassword = _passCtrl.text.isNotEmpty;
    final supportsHeaderEnc = _format != FfiArchiveFormat.zip;
    final destLabel = widget.browser.currentFolder.isEmpty
        ? 'the vault root'
        : '"${widget.browser.currentFolder}/"';

    return PopScope(
      canPop: !_busy,
      child: AlertDialog(
        title: Row(
          children: [
            PyxisIcon('archive', size: 20, color: p.accent),
            const SizedBox(width: 8),
            Text('Compress ${plural(widget.items.length, 'item')}'),
          ],
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 440),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  'Saving archive into $destLabel.',
                  style: TextStyle(fontSize: 12, color: p.muted),
                ),
                const SizedBox(height: 10),
                TextField(
                enableIMEPersonalizedLearning: false,
                controller: _nameCtrl,
                enabled: !_busy,
                decoration: InputDecoration(
                  labelText: 'Archive name',
                  suffixText: '.${_formatExt(_format)}',
                ),
              ),
              const SizedBox(height: 14),
              Text(
                'Format',
                style: TextStyle(fontSize: 12, color: p.muted),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                children: FfiArchiveFormat.values.map((fmt) {
                  return ChoiceChip(
                    label: Text(_formatLabel(fmt)),
                    selected: _format == fmt,
                    onSelected: _busy
                        ? null
                        : (_) => setState(() => _format = fmt),
                  );
                }).toList(),
              ),
              const SizedBox(height: 14),
              Text(
                'Compression level',
                style: TextStyle(fontSize: 12, color: p.muted),
              ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 8,
                children: [
                  (FfiCompressionLevel.store, 'Store'),
                  (FfiCompressionLevel.fast, 'Fast'),
                  (FfiCompressionLevel.normal, 'Normal'),
                  (FfiCompressionLevel.max, 'Max'),
                ].map((pair) {
                  return ChoiceChip(
                    label: Text(pair.$2),
                    selected: _level == pair.$1,
                    onSelected: _busy
                        ? null
                        : (_) => setState(() => _level = pair.$1),
                  );
                }).toList(),
              ),
              const SizedBox(height: 14),
              TextField(
                enableIMEPersonalizedLearning: false,
                enableSuggestions: false,
                autocorrect: false,
                controller: _passCtrl,
                enabled: !_busy,
                obscureText: _obscure,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  labelText: 'Archive password (optional)',
                  hintText: 'Leave empty for no extra password',
                  suffixIcon: IconButton(
                    icon: PyxisIcon(_obscure ? 'eye' : 'eye-off', size: 18),
                    tooltip: _obscure ? 'Show password' : 'Hide password',
                    onPressed: () => setState(() => _obscure = !_obscure),
                  ),
                ),
              ),
              if (hasPassword) ...[
                const SizedBox(height: 10),
                TextField(
                  enableIMEPersonalizedLearning: false,
                  enableSuggestions: false,
                  autocorrect: false,
                  controller: _confirmCtrl,
                  enabled: !_busy,
                  obscureText: _obscure,
                  decoration: const InputDecoration(
                    labelText: 'Confirm archive password',
                  ),
                ),
                const SizedBox(height: 8),
                if (supportsHeaderEnc)
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    title: const Text(
                      'Encrypt filenames (header encryption)',
                      style: TextStyle(fontSize: 13),
                    ),
                    value: _encryptHeaders,
                    onChanged: _busy
                        ? null
                        : (v) => setState(() => _encryptHeaders = v ?? true),
                  )
                else
                  Container(
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.line),
                    ),
                    child: Text(
                      'ZIP encrypts file contents with AES-256, but the ZIP format does '
                      'not encrypt filenames if exported outside the vault. Use 7z or RAR '
                      'to encrypt filenames too.',
                      style: TextStyle(fontSize: 12, color: p.muted),
                    ),
                  ),
              ],
              const SizedBox(height: 8),
              CheckboxListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                controlAffinity: ListTileControlAffinity.leading,
                title: const Text(
                  'Delete originals inside vault after compressing',
                  style: TextStyle(fontSize: 13),
                ),
                value: _deleteOriginals,
                onChanged: _busy
                    ? null
                    : (v) => setState(() => _deleteOriginals = v ?? false),
              ),
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(
                  _error!,
                  style: TextStyle(color: p.danger, fontSize: 13),
                ),
              ],
              if (_busy) ...[
                const SizedBox(height: 10),
                ListenableBuilder(
                  listenable: widget.browser.app,
                  builder: (_, _) {
                    final progress = widget.browser.app.progress;
                    if (progress != null) {
                      return ProgressPanel(progress: progress);
                    }
                    return const LinearProgressIndicator();
                  },
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy
              ? () => widget.browser.app.cancelOperation()
              : () => Navigator.of(context).pop(),
          child: Text(_busy ? 'Cancel compression' : 'Cancel'),
        ),
        FilledButton(
          onPressed: _busy ? null : _submit,
          child: const Text('Compress'),
        ),
      ],
    ),
    );
  }
}

/// Opens the in-vault "Extract archive" dialog for a `.zip`, `.7z`, or `.rar` entry.
Future<void> showExtractDialog(
  BuildContext context,
  BrowserController browser,
  FfiEntryInfo entry,
) async {
  await showDialog<void>(
    context: context,
    barrierDismissible: false,
    builder: (ctx) => _ExtractDialog(browser: browser, entry: entry),
  );
}

class _ExtractDialog extends StatefulWidget {
  const _ExtractDialog({required this.browser, required this.entry});

  final BrowserController browser;
  final FfiEntryInfo entry;

  @override
  State<_ExtractDialog> createState() => _ExtractDialogState();
}

class _ExtractDialogState extends State<_ExtractDialog> {
  final TextEditingController _passCtrl = TextEditingController();

  FfiArchiveInspection? _inspection;
  bool _loading = true;
  bool _extracting = false;
  bool _obscure = true;
  bool _createSubfolder = true;
  bool _deleteArchive = false;
  FfiConflictMode _conflictMode = FfiConflictMode.keepBoth;
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_inspect());
  }

  @override
  void dispose() {
    _passCtrl.clear();
    _passCtrl.dispose();
    super.dispose();
  }

  Future<void> _inspect({String? password}) async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final info = await widget.browser.inspectArchive(
        widget.entry.id,
        password: password,
      );
      if (!mounted) return;
      setState(() {
        _inspection = info;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = PyxisUiError.from(e).message;
      });
    }
  }

  Future<void> _extract() async {
    final insp = _inspection;
    final pw = _passCtrl.text;
    if ((insp?.encrypted ?? false) && pw.isEmpty) {
      setState(() => _error = 'Enter the archive password to extract.');
      return;
    }

    setState(() {
      _extracting = true;
      _error = null;
    });

    final destFolder = parentFolderOf(widget.entry.name);
    try {
      await widget.browser.extractArchive(
        FfiExtractRequest(
          entryId: widget.entry.id,
          destFolder: destFolder,
          createSubfolder: _createSubfolder,
          password: pw.isEmpty ? null : pw,
          conflictMode: _conflictMode,
          deleteArchive: _deleteArchive,
        ),
      );
      _passCtrl.clear();
      if (mounted) Navigator.of(context).pop();
    } catch (e) {
      if (mounted) {
        setState(() {
          _extracting = false;
          _error = PyxisUiError.from(e).message;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final insp = _inspection;
    final readOnly = widget.browser.app.vaultInfo?.readOnly ?? false;
    final needsPassword = insp?.encrypted ?? false;
    final destFolder = parentFolderOf(widget.entry.name);
    final destLabel = destFolder.isEmpty ? 'the vault root' : '"$destFolder/"';

    return PopScope(
      canPop: !_extracting,
      child: AlertDialog(
        title: Row(
          children: [
            PyxisIcon('archive', size: 20, color: p.accent),
            const SizedBox(width: 8),
            Expanded(
              child: Text(
                _leafOf(widget.entry.name),
                overflow: TextOverflow.ellipsis,
              ),
            ),
          ],
        ),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 460),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                if (!readOnly && !_loading && insp != null) ...[
                  Text(
                    'Extracting into $destLabel.',
                    style: TextStyle(fontSize: 12, color: p.muted),
                  ),
                  const SizedBox(height: 8),
                ],
                if (_loading) ...[
                const Padding(
                  padding: EdgeInsets.symmetric(vertical: 16),
                  child: Center(child: CircularProgressIndicator()),
                ),
              ] else if (insp != null) ...[
                Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    Chip(
                      label: Text(_formatLabel(insp.format)),
                      visualDensity: VisualDensity.compact,
                    ),
                    if (!insp.headerEncrypted) ...[
                      Chip(
                        label: Text(plural(insp.entryCount.toInt(), 'item')),
                        visualDensity: VisualDensity.compact,
                      ),
                      Chip(
                        label: Text(
                          formatSize(insp.totalUncompressedBytes.toInt()),
                        ),
                        visualDensity: VisualDensity.compact,
                      ),
                    ],
                    if (insp.encrypted)
                      Chip(
                        avatar: PyxisIcon('lock', size: 14, color: p.accent),
                        label: const Text('Password-protected'),
                        visualDensity: VisualDensity.compact,
                      ),
                  ],
                ),
                const SizedBox(height: 10),
                if (insp.headerEncrypted)
                  Container(
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.line),
                    ),
                    child: Text(
                      'Filenames in this archive are encrypted. Enter the password to '
                      'preview its contents or extract directly.',
                      style: TextStyle(fontSize: 12, color: p.muted),
                    ),
                  )
                else if (insp.sampleNames.isNotEmpty)
                  Container(
                    constraints: const BoxConstraints(maxHeight: 150),
                    padding: const EdgeInsets.all(8),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      borderRadius: BorderRadius.circular(8),
                      border: Border.all(color: p.line),
                    ),
                    child: SingleChildScrollView(
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          for (final name in insp.sampleNames)
                            Text(
                              name,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontFamily: 'monospace',
                                fontSize: 12,
                              ),
                            ),
                          if (insp.truncatedSample)
                            Text(
                              '…more items not shown',
                              style: TextStyle(
                                fontSize: 11,
                                color: p.muted,
                                fontStyle: FontStyle.italic,
                              ),
                            ),
                        ],
                      ),
                    ),
                  ),
                if (needsPassword) ...[
                  const SizedBox(height: 12),
                  Row(
                    children: [
                      Expanded(
                        child: TextField(
                          enableIMEPersonalizedLearning: false,
                          enableSuggestions: false,
                          autocorrect: false,
                          controller: _passCtrl,
                          enabled: !_extracting,
                          obscureText: _obscure,
                          decoration: InputDecoration(
                            labelText: 'Archive password',
                            suffixIcon: IconButton(
                              icon: PyxisIcon(
                                _obscure ? 'eye' : 'eye-off',
                                size: 18,
                              ),
                              onPressed: () =>
                                  setState(() => _obscure = !_obscure),
                            ),
                          ),
                          onSubmitted: (_) {
                            if (insp.headerEncrypted) {
                              unawaited(_inspect(password: _passCtrl.text));
                            } else if (!readOnly) {
                              unawaited(_extract());
                            }
                          },
                        ),
                      ),
                      if (insp.headerEncrypted) ...[
                        const SizedBox(width: 8),
                        OutlinedButton(
                          onPressed: _extracting
                              ? null
                              : () => unawaited(
                                  _inspect(password: _passCtrl.text),
                                ),
                          child: const Text('Preview'),
                        ),
                      ],
                    ],
                  ),
                ],
                if (!readOnly) ...[
                  const SizedBox(height: 10),
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    title: const Text(
                      'Extract into a new subfolder',
                      style: TextStyle(fontSize: 13),
                    ),
                    value: _createSubfolder,
                    onChanged: _extracting
                        ? null
                        : (v) => setState(() => _createSubfolder = v ?? true),
                  ),
                  Wrap(
                    spacing: 10,
                    runSpacing: 4,
                    crossAxisAlignment: WrapCrossAlignment.center,
                    children: [
                      Text(
                        'If a file exists:',
                        style: TextStyle(fontSize: 13, color: p.muted),
                      ),
                      DropdownButton<FfiConflictMode>(
                        value: _conflictMode,
                        onChanged: _extracting
                            ? null
                            : (v) {
                                if (v != null) {
                                  setState(() => _conflictMode = v);
                                }
                              },
                        items: const [
                          DropdownMenuItem(
                            value: FfiConflictMode.keepBoth,
                            child: Text('Keep both'),
                          ),
                          DropdownMenuItem(
                            value: FfiConflictMode.skip,
                            child: Text('Skip'),
                          ),
                          DropdownMenuItem(
                            value: FfiConflictMode.replace,
                            child: Text('Replace'),
                          ),
                        ],
                      ),
                    ],
                  ),
                  CheckboxListTile(
                    dense: true,
                    contentPadding: EdgeInsets.zero,
                    controlAffinity: ListTileControlAffinity.leading,
                    title: const Text(
                      'Delete archive inside vault after extracting',
                      style: TextStyle(fontSize: 13),
                    ),
                    value: _deleteArchive,
                    onChanged: _extracting
                        ? null
                        : (v) => setState(() => _deleteArchive = v ?? false),
                  ),
                ],
              ],
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(
                  _error!,
                  style: TextStyle(color: p.danger, fontSize: 13),
                ),
              ],
              if (_extracting) ...[
                const SizedBox(height: 10),
                ListenableBuilder(
                  listenable: widget.browser.app,
                  builder: (_, _) {
                    final progress = widget.browser.app.progress;
                    if (progress != null) {
                      return ProgressPanel(progress: progress);
                    }
                    return const LinearProgressIndicator();
                  },
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _extracting
              ? () => widget.browser.app.cancelOperation()
              : () => Navigator.of(context).pop(),
          child: Text(_extracting ? 'Cancel extraction' : 'Close'),
        ),
        if (!readOnly && insp != null)
          FilledButton(
            onPressed: _extracting ? null : _extract,
            child: const Text('Extract'),
          ),
      ],
    ),
    );
  }
}
