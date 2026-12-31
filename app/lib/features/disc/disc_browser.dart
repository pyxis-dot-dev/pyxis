import 'dart:async';
import 'dart:typed_data';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/player/video_player_screen.dart';
import 'package:pyxis/features/viewer/markdown_preview.dart';
import 'package:pyxis/features/viewer/pdf_viewer.dart';

/// Browses a disc image (`.iso`) stored in the vault, read-only.
///
/// Members are decrypted into RAM only when opened. Pictures, text, PDFs and
/// videos open here, and a DVD-Video disc plays by title. Everything else is
/// copied into the vault first ("Extract to vault"), where it is ordinary
/// vault ciphertext. There is no
/// export from this screen, on any platform (`LAW-03.5`), and the disc
/// handle dies on close and on Lock.
class DiscBrowserScreen extends StatefulWidget {
  const DiscBrowserScreen({
    super.key,
    required this.app,
    required this.browser,
    required this.entry,
  });

  final PyxisAppController app;
  final BrowserController browser;
  final FfiEntryInfo entry;

  @override
  State<DiscBrowserScreen> createState() => _DiscBrowserScreenState();
}

String _leafOf(String path) {
  final idx = path.lastIndexOf('/');
  return idx >= 0 ? path.substring(idx + 1) : path;
}

String discIconFor(String kind) => switch (kind) {
  'folder' => 'folder',
  'image' => 'image',
  'video' => 'film',
  'audio' => 'music',
  'archive' => 'archive',
  'disc' => 'disc',
  'pdf' => 'file-pdf',
  'text' => 'file-text',
  _ => 'file',
};

String _namesLabel(String names) => switch (names) {
  'rockRidge' => 'Rock Ridge names',
  'joliet' => 'Joliet names',
  _ => 'ISO 9660 names',
};

int _skippedTotal(FfiDiscSkipped s) =>
    s.symlinks +
    s.special +
    s.malformed +
    s.loops +
    s.tooDeep +
    s.outOfRange +
    s.unsupported;

/// Pops the route when the vault locks or closes. The Rust side has already
/// dropped the disc handle by then, so the screen must not linger.
mixin _PopOnLock<T extends StatefulWidget> on State<T> {
  PyxisAppController get app;
  bool _popped = false;

  /// Wipes anything the screen holds in RAM.
  void wipe();

  @override
  void initState() {
    super.initState();
    app.addListener(_onAppChanged);
  }

  @override
  void dispose() {
    app.removeListener(_onAppChanged);
    super.dispose();
  }

  void _onAppChanged() {
    if (app.screen == AppScreen.vault || !mounted || _popped) return;
    _popped = true;
    wipe();
    // Remove this screen's own route: with several disc screens stacked,
    // each listener fires, and a plain pop() could take someone else's.
    final route = ModalRoute.of(context);
    if (route == null || !route.isActive) return;
    final nav = Navigator.of(context);
    if (route.isCurrent) {
      nav.pop();
    } else {
      nav.removeRoute(route);
    }
  }
}

class _DiscBrowserScreenState extends State<DiscBrowserScreen>
    with _PopOnLock<DiscBrowserScreen> {
  @override
  PyxisAppController get app => widget.app;

  FfiDiscInfo? _info;
  final List<FfiDiscFolder> _stack = [];
  final Set<int> _selected = {};
  bool _loading = true;
  bool _busyFolder = false;
  String? _error;

  String? get _token => _info?.token;

  @override
  void initState() {
    super.initState();
    unawaited(_open());
  }

  @override
  void dispose() {
    final tok = _token;
    wipe();
    if (tok != null) {
      unawaited(app.backend.closeDisc(token: tok).catchError((_) {}));
    }
    super.dispose();
  }

  @override
  void wipe() {
    _info = null;
    _stack.clear();
    _selected.clear();
  }

  Future<void> _open() async {
    try {
      final info = await app.backend.inspectDisc(widget.entry.id);
      if (!mounted) {
        unawaited(app.backend.closeDisc(token: info.token).catchError((_) {}));
        return;
      }
      setState(() {
        _info = info;
        _stack
          ..clear()
          ..add(info.root);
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

  Future<void> _enter(FfiDiscMember folder) async {
    final tok = _token;
    if (tok == null || _busyFolder) return;
    app.autoLock.recordActivity();
    setState(() => _busyFolder = true);
    try {
      final listed = await app.backend.listDiscFolder(
        token: tok,
        index: folder.index,
      );
      if (!mounted) return;
      setState(() {
        _stack.add(listed);
        _busyFolder = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() => _busyFolder = false);
      _snack(PyxisUiError.from(e).message);
    }
  }

  void _goTo(int depth) {
    if (depth < 0 || depth >= _stack.length - 1) return;
    app.autoLock.recordActivity();
    setState(() => _stack.removeRange(depth + 1, _stack.length));
  }

  void _snack(String message) {
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(SnackBar(content: Text(message)));
  }

  void _activate(FfiDiscMember m) {
    if (m.isDir) {
      unawaited(_enter(m));
      return;
    }
    final problem = m.problem;
    if (problem != null) {
      _snack(problem);
      return;
    }
    final tok = _token;
    if (tok == null) return;
    app.autoLock.recordActivity();
    final nav = Navigator.of(context);
    switch (m.kind) {
      case 'image':
        unawaited(
          nav.push(
            MaterialPageRoute<void>(
              builder: (_) => DiscImagePreview(app: app, token: tok, member: m),
            ),
          ),
        );
      case 'text':
        unawaited(
          nav.push(
            MaterialPageRoute<void>(
              builder: (_) => DiscTextPreview(app: app, token: tok, member: m),
            ),
          ),
        );
      case 'pdf':
        unawaited(
          nav.push(
            MaterialPageRoute<void>(
              builder: (_) => PdfViewerScreen.withOpener(
                app: app,
                title: m.name,
                opener: (password) => app.backend.openDiscPdf(
                  token: tok,
                  index: m.index,
                  password: password,
                ),
              ),
            ),
          ),
        );
      case 'video':
        final videos = [
          for (final v in _stack.last.children)
            if (v.kind == 'video' && v.problem == null) v,
        ];
        _play([
          for (final v in videos)
            FfiEntryInfo(
              id: '${v.index}',
              name: v.name,
              size: v.size,
              kind: 'video',
              tags: const [],
            ),
        ], videos.indexOf(m));
      default:
        _snack('Extract "${m.name}" to the vault to open it.');
    }
  }

  /// Opens the player on [videos] of this disc (see [DiscVideoSource]).
  void _play(List<FfiEntryInfo> videos, int index) {
    final tok = _token;
    if (tok == null) return;
    app.autoLock.recordActivity();
    if (app.audio.isPlaying) unawaited(app.audio.pause());
    unawaited(
      Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => VideoPlayerScreen.disc(
            app: app,
            source: DiscVideoSource(
              entryId: widget.entry.id,
              token: tok,
              videos: videos,
            ),
            initialIndex: index,
          ),
        ),
      ),
    );
  }

  static String _titleLabel(int i, FfiDvdTitle t) =>
      'Title ${i + 1} · ${formatDuration(Duration(seconds: t.seconds))}';

  void _playTitle(FfiDiscDvd dvd, int index) => _play([
    for (final (i, t) in dvd.titles.indexed)
      FfiEntryInfo(
        id: 't$i',
        name: _titleLabel(i, t),
        size: t.bytes,
        kind: 'video',
        tags: const [],
      ),
  ], index);

  /// Plays the DVD's longest title (the film), or any title from the menu.
  Widget _buildDvdBar(PyxisPalette p, FfiDiscDvd dvd) {
    var main = 0;
    for (final (i, t) in dvd.titles.indexed) {
      if (t.seconds > dvd.titles[main].seconds) main = i;
    }
    final film = dvd.titles[main];
    return Container(
      key: const Key('disc-dvd'),
      margin: const EdgeInsets.fromLTRB(14, 10, 14, 4),
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 10),
      decoration: BoxDecoration(
        color: p.panel2,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.line),
      ),
      child: Row(
        children: [
          PyxisIcon(
            'film',
            size: 22,
            color: dvd.copyProtected ? p.muted : p.accent,
          ),
          const SizedBox(width: 12),
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text(
                  'DVD video',
                  style: TextStyle(fontWeight: FontWeight.w600),
                ),
                Text(
                  dvd.copyProtected
                      ? 'This DVD is copy-protected (CSS), so Pyxis cannot '
                            'play it.'
                      : [
                          formatDuration(Duration(seconds: film.seconds)),
                          if (film.chapters > 1)
                            plural(film.chapters, 'chapter'),
                          if (dvd.titles.length > 1)
                            plural(dvd.titles.length, 'title'),
                        ].join(' · '),
                  style: TextStyle(
                    fontSize: 12,
                    color: dvd.copyProtected ? p.warning : p.muted,
                  ),
                ),
              ],
            ),
          ),
          if (!dvd.copyProtected) ...[
            if (dvd.titles.length > 1)
              PopupMenuButton<int>(
                key: const Key('disc-dvd-titles'),
                icon: const PyxisIcon('list-video', size: 19),
                tooltip: 'Titles',
                onSelected: (i) => _playTitle(dvd, i),
                itemBuilder: (_) => [
                  for (final (i, t) in dvd.titles.indexed)
                    PopupMenuItem(value: i, child: Text(_titleLabel(i, t))),
                ],
              ),
            const SizedBox(width: 4),
            FilledButton.icon(
              key: const Key('disc-dvd-play'),
              icon: PyxisIcon('play', size: 16, color: p.onAccent),
              label: const Text('Play'),
              onPressed: () => _playTitle(dvd, main),
            ),
          ],
        ],
      ),
    );
  }

  void _toggle(FfiDiscMember m) {
    setState(() {
      if (!_selected.remove(m.index)) _selected.add(m.index);
    });
  }

  void _selectAllInFolder() {
    if (_stack.isEmpty) return;
    setState(() {
      for (final m in _stack.last.children) {
        if (m.problem == null) _selected.add(m.index);
      }
    });
  }

  void _clearSelection() {
    if (_selected.isEmpty) return;
    setState(_selected.clear);
  }

  void _handleEscapeOrUp({required bool allowClose}) {
    if (_stack.length > 1) {
      _goTo(_stack.length - 2);
    } else if (allowClose && Navigator.of(context).canPop()) {
      Navigator.of(context).pop();
    }
  }

  Future<void> _extract() async {
    final info = _info;
    if (info == null) return;
    final priorToast = widget.browser.toast;
    final extracted = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (_) => _DiscExtractDialog(
        browser: widget.browser,
        info: info,
        isoName: _leafOf(widget.entry.name),
        destFolder: parentFolderOf(widget.entry.name),
        items: _selected.toList()..sort(),
      ),
    );
    if (!mounted) return;
    if (extracted == true) {
      setState(_selected.clear);
      final latestToast = widget.browser.toast;
      if (latestToast != null && latestToast != priorToast) {
        _snack(latestToast);
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final info = _info;
    final readOnly = app.vaultInfo?.readOnly ?? false;
    final compact = MediaQuery.sizeOf(context).width < 540;
    final label = info == null || info.volumeLabel.isEmpty
        ? _leafOf(widget.entry.name)
        : info.volumeLabel;

    return PopScope(
      canPop: _stack.length <= 1,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) _goTo(_stack.length - 2);
      },
      child: CallbackShortcuts(
        bindings: <ShortcutActivator, VoidCallback>{
          const SingleActivator(LogicalKeyboardKey.escape): () =>
              _handleEscapeOrUp(allowClose: true),
          const SingleActivator(LogicalKeyboardKey.backspace): () =>
              _handleEscapeOrUp(allowClose: false),
        },
        child: Focus(
          autofocus: true,
          child: Listener(
            onPointerDown: (_) => app.autoLock.recordActivity(),
            child: Scaffold(
              appBar: AppBar(
                titleSpacing: 4,
                title: Row(
                  children: [
                    PyxisIcon('disc', size: 18, color: p.accent),
                    const SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        label,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 15,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                actions: [
                  if (info != null)
                    IconButton(
                      icon: const PyxisIcon('info', size: 19),
                      tooltip: 'Disc details',
                      onPressed: () => unawaited(_showDetails(info)),
                    ),
                  if (info != null && !readOnly)
                    Padding(
                      padding: const EdgeInsets.only(right: 8),
                      child: FilledButton.icon(
                        key: const Key('disc-extract'),
                        style: compact
                            ? FilledButton.styleFrom(
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 10,
                                ),
                              )
                            : null,
                        icon: PyxisIcon(
                          'folder-input',
                          size: 16,
                          color: p.onAccent,
                        ),
                        label: Text(
                          compact
                              ? (_selected.isEmpty
                                    ? 'Extract…'
                                    : 'Extract (${_selected.length})')
                              : (_selected.isEmpty
                                    ? 'Extract all to vault…'
                                    : 'Extract ${_selected.length} to vault…'),
                        ),
                        onPressed: () => unawaited(_extract()),
                      ),
                    ),
                ],
              ),
              body: _buildBody(p, info),
            ),
          ),
        ),
      ),
    );
  }

  Widget _buildBody(PyxisPalette p, FfiDiscInfo? info) {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (info == null || _stack.isEmpty) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              PyxisIcon('disc', size: 40, color: p.muted),
              const SizedBox(height: 12),
              Text(
                _error ?? 'This disc image could not be opened.',
                textAlign: TextAlign.center,
                style: TextStyle(color: p.danger),
              ),
            ],
          ),
        ),
      );
    }
    final folder = _stack.last;
    final readOnly = app.vaultInfo?.readOnly ?? false;
    final skipped = _skippedTotal(info.skipped);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (info.dvd case final dvd?) _buildDvdBar(p, dvd),
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 10, 14, 4),
          child: Wrap(
            spacing: 8,
            runSpacing: 6,
            children: [
              _chip(_namesLabel(info.names)),
              _chip(plural(info.fileCount, 'file')),
              _chip(formatSize(info.totalBytes.toInt())),
              if (info.boot.isNotEmpty) _chip('Bootable'),
              if (info.udf) _chip('Also UDF'),
              if (skipped > 0)
                _chip('${plural(skipped, 'item')} not shown', muted: true),
            ],
          ),
        ),
        SizedBox(
          height: 40,
          child: Row(
            children: [
              Expanded(
                child: ListView(
                  scrollDirection: Axis.horizontal,
                  padding: const EdgeInsets.symmetric(horizontal: 8),
                  children: [
                    for (var i = 0; i < _stack.length; i++) ...[
                      if (i > 0)
                        Center(
                          child: PyxisIcon(
                            'chevron-right',
                            size: 14,
                            color: p.muted,
                          ),
                        ),
                      TextButton(
                        onPressed: i == _stack.length - 1
                            ? null
                            : () => _goTo(i),
                        child: Text(
                          i == 0 ? 'Disc' : _leafOf(_stack[i].path),
                          style: TextStyle(
                            color: i == _stack.length - 1 ? p.text : p.accent,
                          ),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              if (!readOnly && folder.children.isNotEmpty) ...[
                TextButton(
                  key: const Key('disc-select-all'),
                  onPressed: _selectAllInFolder,
                  child: const Text('Select all'),
                ),
                if (_selected.isNotEmpty)
                  TextButton(
                    key: const Key('disc-clear-selection'),
                    onPressed: _clearSelection,
                    child: Text('Clear (${_selected.length})'),
                  ),
              ],
            ],
          ),
        ),
        if (_busyFolder) const LinearProgressIndicator(minHeight: 2),
        Divider(height: 1, color: p.line),
        Expanded(
          child: folder.children.isEmpty
              ? Center(
                  child: Text(
                    'This folder is empty.',
                    style: TextStyle(color: p.muted),
                  ),
                )
              : ListView.builder(
                  itemCount: folder.children.length,
                  itemBuilder: (context, i) =>
                      _row(p, folder.children[i], readOnly),
                ),
        ),
      ],
    );
  }

  Widget _chip(String text, {bool muted = false}) {
    final p = PyxisPalette.of(context);
    return Chip(
      label: Text(
        text,
        style: TextStyle(fontSize: 12, color: muted ? p.muted : null),
      ),
      visualDensity: VisualDensity.compact,
    );
  }

  Widget _row(PyxisPalette p, FfiDiscMember m, bool readOnly) {
    final problem = m.problem;
    final dim = problem != null || m.hidden;
    final subtitle = m.isDir
        ? plural(m.childCount, 'item')
        : problem ?? formatSize(m.size.toInt());
    return ListTile(
      key: ValueKey('disc-member-${m.index}'),
      dense: true,
      leading: readOnly
          ? PyxisIcon(
              discIconFor(m.kind),
              size: 20,
              color: dim ? p.muted : p.accent,
            )
          : Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                Checkbox(
                  value: _selected.contains(m.index),
                  onChanged: problem != null ? null : (_) => _toggle(m),
                ),
                PyxisIcon(
                  discIconFor(m.kind),
                  size: 20,
                  color: dim ? p.muted : p.accent,
                ),
              ],
            ),
      title: Text(
        m.name,
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(color: dim ? p.muted : p.text),
      ),
      subtitle: Text(
        subtitle,
        style: TextStyle(
          fontSize: 12,
          color: problem != null ? p.warning : p.muted,
        ),
      ),
      onTap: () => _activate(m),
    );
  }

  Future<void> _showDetails(FfiDiscInfo info) async {
    final p = PyxisPalette.of(context);
    String date(int? secs) => secs == null
        ? '—'
        : DateTime.fromMillisecondsSinceEpoch(
            secs * 1000,
            isUtc: true,
          ).toLocal().toString().split('.').first;
    final rows = <(String, String)>[
      ('Volume', info.volumeLabel.isEmpty ? '—' : info.volumeLabel),
      ('Names', _namesLabel(info.names)),
      ('Files', formatCount(info.fileCount)),
      ('Folders', formatCount(info.folderCount)),
      ('Contents', formatSize(info.totalBytes.toInt())),
      ('Image size', formatSize(info.imageBytes.toInt())),
      ('Created', date(info.created)),
      ('Modified', date(info.modified)),
      if (info.application.isNotEmpty) ('Application', info.application),
      if (info.publisher.isNotEmpty) ('Publisher', info.publisher),
      if (info.preparer.isNotEmpty) ('Prepared by', info.preparer),
      if (info.systemId.isNotEmpty) ('System', info.systemId),
      for (final b in info.boot)
        (
          'Boot entry',
          '${b.platform}, ${b.emulation}'
              '${b.bootable ? '' : ' (not bootable)'}',
        ),
    ];
    final s = info.skipped;
    final skippedRows = <(String, int)>[
      ('Symbolic links', s.symlinks),
      ('Devices and other special files', s.special),
      ('Damaged records', s.malformed),
      ('Folder loops', s.loops),
      ('Too deeply nested', s.tooDeep),
      ('Pointing past the image', s.outOfRange),
      ('Unsupported', s.unsupported),
    ].where((r) => r.$2 > 0).toList();
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Disc details'),
        content: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 440),
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final r in rows)
                  Padding(
                    padding: const EdgeInsets.symmetric(vertical: 3),
                    child: Row(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        SizedBox(
                          width: 110,
                          child: Text(
                            r.$1,
                            style: TextStyle(fontSize: 13, color: p.muted),
                          ),
                        ),
                        Expanded(
                          child: Text(
                            r.$2,
                            style: const TextStyle(fontSize: 13),
                          ),
                        ),
                      ],
                    ),
                  ),
                if (skippedRows.isNotEmpty) ...[
                  const SizedBox(height: 12),
                  Text(
                    'Not shown',
                    style: TextStyle(fontSize: 12, color: p.muted),
                  ),
                  const SizedBox(height: 4),
                  for (final r in skippedRows)
                    Text(
                      '${r.$1}: ${r.$2}',
                      style: const TextStyle(fontSize: 13),
                    ),
                ],
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Close'),
          ),
        ],
      ),
    );
  }
}

class _DiscExtractDialog extends StatefulWidget {
  const _DiscExtractDialog({
    required this.browser,
    required this.info,
    required this.isoName,
    required this.destFolder,
    required this.items,
  });

  final BrowserController browser;
  final FfiDiscInfo info;
  final String isoName;
  final String destFolder;
  final List<int> items;

  @override
  State<_DiscExtractDialog> createState() => _DiscExtractDialogState();
}

class _DiscExtractDialogState extends State<_DiscExtractDialog> {
  bool _createSubfolder = true;
  bool _extracting = false;
  FfiConflictMode _conflictMode = FfiConflictMode.keepBoth;
  String? _error;

  PyxisAppController get _app => widget.browser.app;

  @override
  void initState() {
    super.initState();
    _app.addListener(_onAppChanged);
  }

  @override
  void dispose() {
    _app.removeListener(_onAppChanged);
    super.dispose();
  }

  void _onAppChanged() {
    if (mounted) setState(() {});
  }

  Future<void> _extract() async {
    setState(() {
      _extracting = true;
      _error = null;
    });
    try {
      await widget.browser.extractDisc(
        FfiDiscExtractRequest(
          token: widget.info.token,
          items: Uint32List.fromList(widget.items),
          destFolder: widget.destFolder,
          createSubfolder: _createSubfolder,
          conflictMode: _conflictMode,
        ),
      );
      if (mounted) Navigator.of(context).pop(true);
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
    final what = widget.items.isEmpty
        ? 'All ${plural(widget.info.fileCount, 'file')} '
              '(${formatSize(widget.info.totalBytes.toInt())})'
        : plural(widget.items.length, 'selected item');
    final dest = widget.destFolder.isEmpty
        ? 'the vault root'
        : '"${widget.destFolder}/"';
    final progress = _app.progress;
    return PopScope(
      canPop: !_extracting,
      child: AlertDialog(
        title: Row(
        children: [
          PyxisIcon('disc', size: 20, color: p.accent),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Extract from ${widget.isoName}',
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
              Text('$what into $dest.', style: const TextStyle(fontSize: 13)),
              const SizedBox(height: 4),
              Text(
                'Files are encrypted into the vault. Nothing is written to '
                'the device outside it.',
                style: TextStyle(fontSize: 12, color: p.muted),
              ),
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
                            if (v != null) setState(() => _conflictMode = v);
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
              if (_error != null) ...[
                const SizedBox(height: 8),
                Text(_error!, style: TextStyle(color: p.danger, fontSize: 13)),
              ],
              if (_extracting) ...[
                const SizedBox(height: 10),
                if (progress != null)
                  ProgressPanel(progress: progress)
                else
                  const LinearProgressIndicator(),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _extracting
              ? _app.cancelOperation
              : () => Navigator.of(context).pop(false),
          child: Text(_extracting ? 'Cancel extraction' : 'Close'),
        ),
        FilledButton(
          key: const Key('disc-extract-confirm'),
          onPressed: _extracting ? null : _extract,
          child: const Text('Extract'),
        ),
      ],
    ),
    );
  }
}

/// A picture inside a disc image, decrypted into RAM. No editing, no
/// export; the bytes are zero-filled when the screen closes.
class DiscImagePreview extends StatefulWidget {
  const DiscImagePreview({
    super.key,
    required this.app,
    required this.token,
    required this.member,
  });

  final PyxisAppController app;
  final String token;
  final FfiDiscMember member;

  @override
  State<DiscImagePreview> createState() => _DiscImagePreviewState();
}

class _DiscImagePreviewState extends State<DiscImagePreview>
    with _PopOnLock<DiscImagePreview> {
  @override
  PyxisAppController get app => widget.app;

  Uint8List? _bytes;
  String? _error;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  @override
  void dispose() {
    wipe();
    super.dispose();
  }

  @override
  void wipe() {
    final bytes = _bytes;
    _bytes = null;
    if (bytes != null) {
      unawaited(MemoryImage(bytes).evict());
      bytes.fillRange(0, bytes.length, 0);
    }
  }

  Future<void> _load() async {
    try {
      final media = await app.backend.getDiscImage(
        token: widget.token,
        index: widget.member.index,
      );
      if (!mounted || _popped) {
        media.bytes.fillRange(0, media.bytes.length, 0);
        return;
      }
      setState(() => _bytes = media.bytes);
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e).message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final bytes = _bytes;
    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.escape): () {
          if (Navigator.of(context).canPop()) Navigator.of(context).pop();
        },
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            titleSpacing: 4,
            title: Text(widget.member.name, overflow: TextOverflow.ellipsis),
          ),
          body: Center(
            child: bytes != null
                ? InteractiveViewer(
                    maxScale: 6,
                    child: Image.memory(
                      bytes,
                      fit: BoxFit.contain,
                      gaplessPlayback: true,
                      errorBuilder: (_, _, _) => Text(
                        'This picture could not be shown.',
                        style: TextStyle(color: p.danger),
                      ),
                    ),
                  )
                : _error != null
                ? Padding(
                    padding: const EdgeInsets.all(24),
                    child: Text(_error!, style: TextStyle(color: p.danger)),
                  )
                : const CircularProgressIndicator(),
          ),
        ),
      ),
    );
  }
}

/// A text or Markdown file inside a disc image, read-only and offline.
class DiscTextPreview extends StatefulWidget {
  const DiscTextPreview({
    super.key,
    required this.app,
    required this.token,
    required this.member,
  });

  final PyxisAppController app;
  final String token;
  final FfiDiscMember member;

  @override
  State<DiscTextPreview> createState() => _DiscTextPreviewState();
}

class _DiscTextPreviewState extends State<DiscTextPreview>
    with _PopOnLock<DiscTextPreview> {
  @override
  PyxisAppController get app => widget.app;

  String? _text;
  String? _error;

  bool get _isMarkdown {
    final n = widget.member.name.toLowerCase();
    return n.endsWith('.md') || n.endsWith('.markdown');
  }

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  @override
  void dispose() {
    wipe();
    super.dispose();
  }

  @override
  void wipe() => _text = null;

  Future<void> _load() async {
    try {
      final text = await app.backend.readDiscText(
        token: widget.token,
        index: widget.member.index,
      );
      if (!mounted || _popped) return;
      setState(() => _text = text);
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e).message);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final text = _text;
    return CallbackShortcuts(
      bindings: <ShortcutActivator, VoidCallback>{
        const SingleActivator(LogicalKeyboardKey.escape): () {
          if (Navigator.of(context).canPop()) Navigator.of(context).pop();
        },
      },
      child: Focus(
        autofocus: true,
        child: Scaffold(
          appBar: AppBar(
            titleSpacing: 4,
            title: Text(widget.member.name, overflow: TextOverflow.ellipsis),
          ),
          body: text != null
              ? _isMarkdown
                    ? PyxisMarkdownPreview(
                        markdown: text,
                        secureClipboard: app.secureClipboard,
                      )
                    : SingleChildScrollView(
                        padding: const EdgeInsets.all(20),
                        child: SelectionArea(
                          child: Text(
                            text,
                            style: const TextStyle(
                              fontFamily: 'monospace',
                              fontSize: 13,
                              height: 1.4,
                            ),
                          ),
                        ),
                      )
              : Center(
                  child: _error != null
                      ? Padding(
                          padding: const EdgeInsets.all(24),
                          child:
                              Text(_error!, style: TextStyle(color: p.danger)),
                        )
                      : const CircularProgressIndicator(),
                ),
        ),
      ),
    );
  }
}
