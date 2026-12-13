import 'dart:async';
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/viewer/markdown_preview.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Pure text statistics displayed in the editor's status bar.
class TextDocumentStats {
  const TextDocumentStats({
    required this.lines,
    required this.words,
    required this.characters,
    required this.bytes,
    required this.cursorLine,
    required this.cursorCol,
  });

  final int lines;
  final int words;
  final int characters;
  final int bytes;
  final int cursorLine;
  final int cursorCol;

  static TextDocumentStats compute(String text, TextSelection selection) {
    final lines = text.isEmpty ? 1 : '\n'.allMatches(text).length + 1;
    final words = text.trim().isEmpty
        ? 0
        : text.trim().split(RegExp(r'\s+')).length;
    final bytes = utf8.encode(text).length;

    var offset = selection.baseOffset;
    if (offset < 0) offset = 0;
    if (offset > text.length) offset = text.length;

    var curLine = 1;
    var lastNewline = -1;
    for (var i = 0; i < offset; i++) {
      if (text.codeUnitAt(i) == 0x0A) {
        curLine++;
        lastNewline = i;
      }
    }
    final curCol = offset - lastNewline;

    return TextDocumentStats(
      lines: lines,
      words: words,
      characters: text.length,
      bytes: bytes,
      cursorLine: curLine,
      cursorCol: curCol,
    );
  }
}

/// Returns all non-overlapping match ranges of [query] inside [text].
List<TextRange> findTextMatches(
  String text,
  String query, {
  bool caseSensitive = false,
}) {
  if (query.isEmpty || text.isEmpty) return const [];
  final haystack = caseSensitive ? text : text.toLowerCase();
  final needle = caseSensitive ? query : query.toLowerCase();
  final matches = <TextRange>[];
  var start = 0;
  while (start <= haystack.length - needle.length) {
    final idx = haystack.indexOf(needle, start);
    if (idx < 0) break;
    matches.add(TextRange(start: idx, end: idx + needle.length));
    start = idx + needle.length;
  }
  return matches;
}

/// Returns true if [fileName] is a Markdown document.
bool isMarkdownFileName(String fileName) {
  final lower = fileName.toLowerCase();
  return lower.endsWith('.md') || lower.endsWith('.markdown');
}

/// Short uppercase extension badge for the editor header (e.g. `MD`, `TXT`, `JSON`).
String textFileBadge(String fileName) {
  final last = fileName.split('/').last;
  final dot = last.lastIndexOf('.');
  if (dot <= 0 || dot == last.length - 1) return 'TXT';
  final ext = last.substring(dot + 1).toUpperCase();
  if (ext == 'MARKDOWN') return 'MD';
  return ext.length <= 5 ? ext : ext.substring(0, 5);
}

enum _EditorMode { edit, split, preview }

/// Modern, distraction-free in-vault plain text & Markdown editor.
///
/// Security invariants:
/// * Plaintext lives strictly in memory while the vault is unlocked and is
///   wiped immediately on vault Lock or screen disposal.
/// * Saves atomically back into `vault.pxc` via `PyxisBackend.saveTextFile`
///   with zero temporary plaintext files.
class TextEditorScreen extends StatefulWidget {
  const TextEditorScreen({
    super.key,
    required this.app,
    required this.entry,
    this.initialContent,
    this.initialLine,
    this.initialSearchQuery,
    this.onSaved,
    this.onExportEntry,
  });

  final PyxisAppController app;
  final FfiEntryInfo entry;

  /// Optional pre-loaded text (e.g. right after creating a brand-new note).
  final String? initialContent;

  /// Optional 1-based line number to jump the cursor to after opening.
  final int? initialLine;

  /// Optional query to pre-populate the Find bar and highlight after opening
  /// (e.g. from the `Ctrl+K` full-text note search).
  final String? initialSearchQuery;

  /// Called after a successful encrypted save with the updated entry metadata.
  final void Function(FfiEntryInfo updated)? onSaved;
  final Future<void> Function(FfiEntryInfo entry)? onExportEntry;

  @override
  State<TextEditorScreen> createState() => _TextEditorScreenState();
}

class _TextEditorScreenState extends State<TextEditorScreen> {
  final TextEditingController _textCtrl = TextEditingController();
  final UndoHistoryController _undoCtrl = UndoHistoryController();
  final TextEditingController _findCtrl = TextEditingController();
  final TextEditingController _replaceCtrl = TextEditingController();
  final FocusNode _editorFocus = FocusNode();
  final FocusNode _findFocus = FocusNode();

  late FfiEntryInfo _entry;
  String _savedText = '';
  bool _loading = true;
  bool _saving = false;
  bool _justSaved = false;
  bool _popped = false;
  String? _error;

  _EditorMode _mode = _EditorMode.edit;
  bool _monospace = false;
  bool _wordWrap = true;
  double _fontSize = 15;

  bool _findVisible = false;
  bool _replaceVisible = false;
  bool _caseSensitive = false;
  List<TextRange> _matches = const [];
  int _activeMatch = -1;

  DateTime _lastActivityPing = DateTime.fromMillisecondsSinceEpoch(0);
  Timer? _savedToastTimer;

  bool get _readOnly => widget.app.vaultInfo?.readOnly ?? false;
  bool get _isMarkdown => isMarkdownFileName(_entry.name);
  bool get _isDirty => !_loading && _error == null && _textCtrl.text != _savedText;

  @override
  void initState() {
    super.initState();
    _entry = widget.entry;
    _monospace = !_isMarkdown && !_entry.name.toLowerCase().endsWith('.txt');
    widget.app.addListener(_onAppStateChanged);
    _textCtrl.addListener(_onTextOrSelectionChanged);
    _findCtrl.addListener(_recomputeMatches);

    if (widget.initialContent != null) {
      _savedText = widget.initialContent!;
      _textCtrl.text = widget.initialContent!;
      _loading = false;
      _applyInitialJump();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _editorFocus.requestFocus();
      });
    } else {
      unawaited(_loadContent());
    }
  }

  /// Jumps the cursor to [widget.initialLine] and/or opens the Find bar for
  /// [widget.initialSearchQuery] once note content is loaded.
  void _applyInitialJump() {
    final text = _textCtrl.text;
    final query = widget.initialSearchQuery?.trim();
    if (query != null && query.isNotEmpty) {
      _findVisible = true;
      _findCtrl.text = query;
      _matches = findTextMatches(text, query, caseSensitive: _caseSensitive);
      if (_matches.isNotEmpty) {
        var targetIdx = 0;
        final targetLine = widget.initialLine;
        if (targetLine != null && targetLine > 1) {
          final lineOffset = _offsetForLine(text, targetLine);
          final found = _matches.indexWhere((m) => m.start >= lineOffset);
          if (found >= 0) targetIdx = found;
        }
        _activeMatch = targetIdx;
        final match = _matches[targetIdx];
        _textCtrl.selection = TextSelection(
          baseOffset: match.start,
          extentOffset: match.end,
        );
        return;
      }
    }
    final line = widget.initialLine;
    if (line != null && line > 1 && text.isNotEmpty) {
      final offset = _offsetForLine(text, line);
      _textCtrl.selection = TextSelection.collapsed(offset: offset);
    }
  }

  static int _offsetForLine(String text, int lineNumber) {
    if (lineNumber <= 1) return 0;
    var currentLine = 1;
    for (var i = 0; i < text.length; i++) {
      if (text.codeUnitAt(i) == 0x0A) {
        currentLine++;
        if (currentLine == lineNumber) {
          return (i + 1).clamp(0, text.length);
        }
      }
    }
    return text.length;
  }

  @override
  void dispose() {
    _savedToastTimer?.cancel();
    widget.app.removeListener(_onAppStateChanged);
    _textCtrl.removeListener(_onTextOrSelectionChanged);
    _findCtrl.removeListener(_recomputeMatches);
    _wipePlaintext();
    _textCtrl.dispose();
    _undoCtrl.dispose();
    _findCtrl.dispose();
    _replaceCtrl.dispose();
    _editorFocus.dispose();
    _findFocus.dispose();
    super.dispose();
  }

  void _wipePlaintext() {
    _savedText = '';
    _matches = const [];
    _activeMatch = -1;
    _textCtrl.clear();
    _findCtrl.clear();
    _replaceCtrl.clear();
  }

  void _onAppStateChanged() {
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      _wipePlaintext();
      Navigator.of(context).pop();
    }
  }

  void _pingActivity() {
    final now = DateTime.now();
    if (now.difference(_lastActivityPing) >= const Duration(seconds: 3)) {
      _lastActivityPing = now;
      widget.app.autoLock.recordActivity();
    }
  }

  void _onTextOrSelectionChanged() {
    if (!mounted) return;
    _pingActivity();
    if (_findVisible && _findCtrl.text.isNotEmpty) {
      _recomputeMatches(selectCurrent: false);
    }
    if (_justSaved && _textCtrl.text != _savedText) {
      _justSaved = false;
    }
    setState(() {});
  }

  Future<void> _loadContent() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final content = await widget.app.backend.readTextFile(entryId: _entry.id);
      if (!mounted) return;
      _savedText = content;
      _textCtrl.value = TextEditingValue(
        text: content,
        selection: const TextSelection.collapsed(offset: 0),
      );
      _applyInitialJump();
      setState(() => _loading = false);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = PyxisUiError.from(e).message;
      });
    }
  }

  Future<bool> _save() async {
    if (_readOnly || _saving || _loading || _error != null) return false;
    if (!_isDirty) return true;

    final snapshot = _textCtrl.text;
    setState(() => _saving = true);
    try {
      final updated = await widget.app.backend.saveTextFile(
        entryId: _entry.id,
        content: snapshot,
      );
      if (!mounted) return false;
      _savedText = snapshot;
      _entry = updated;
      _savedToastTimer?.cancel();
      _savedToastTimer = Timer(const Duration(seconds: 2), () {
        if (mounted) setState(() => _justSaved = false);
      });
      setState(() {
        _saving = false;
        _justSaved = _textCtrl.text == _savedText;
      });
      widget.onSaved?.call(updated);
      unawaited(widget.app.refreshVault());
      return true;
    } catch (e) {
      if (!mounted) return false;
      setState(() => _saving = false);
      final uiErr = PyxisUiError.from(e);
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(uiErr.message),
          backgroundColor: PyxisPalette.of(context).danger.withValues(alpha: 0.9),
        ),
      );
      return false;
    }
  }

  Future<void> _handleBackRequest() async {
    if (_popped) return;
    if (!_isDirty) {
      _popped = true;
      Navigator.of(context).pop();
      return;
    }

    final choice = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Unsaved changes'),
        content: Text(
          '"${_entry.name.split('/').last}" has unsaved edits. Save them to the encrypted vault before closing?',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop('cancel'),
            child: const Text('Cancel'),
          ),
          OutlinedButton(
            onPressed: () => Navigator.of(ctx).pop('discard'),
            child: const Text('Discard'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(ctx).pop('save'),
            child: const Text('Save & close'),
          ),
        ],
      ),
    );

    if (!mounted || choice == null || choice == 'cancel') return;
    if (choice == 'save') {
      final ok = await _save();
      if (!ok || !mounted || _popped) return;
    }
    _popped = true;
    Navigator.of(context).pop();
  }

  // ---- Find & Replace ----------------------------------------------------

  void _openFind({bool withReplace = false}) {
    setState(() {
      _findVisible = true;
      if (withReplace && !_readOnly) {
        _replaceVisible = true;
      }
      if (_mode == _EditorMode.preview) {
        _mode = _EditorMode.edit;
      }
    });
    // Pre-fill selected text if the user highlighted a short single-line word.
    final sel = _textCtrl.selection;
    if (sel.isValid && !sel.isCollapsed) {
      final selected = _textCtrl.text.substring(sel.start, sel.end);
      if (selected.isNotEmpty &&
          selected.length <= 80 &&
          !selected.contains('\n')) {
        _findCtrl.text = selected;
      }
    }
    _recomputeMatches(selectCurrent: false);
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _findFocus.requestFocus();
    });
  }

  void _closeFind() {
    setState(() {
      _findVisible = false;
      _replaceVisible = false;
      _matches = const [];
      _activeMatch = -1;
    });
    _editorFocus.requestFocus();
  }

  void _recomputeMatches({bool selectCurrent = true}) {
    final query = _findCtrl.text;
    final next = findTextMatches(
      _textCtrl.text,
      query,
      caseSensitive: _caseSensitive,
    );
    var nextIdx = -1;
    if (next.isNotEmpty) {
      final curOffset = _textCtrl.selection.baseOffset.clamp(
        0,
        _textCtrl.text.length,
      );
      nextIdx = next.indexWhere((r) => r.start >= curOffset);
      if (nextIdx < 0) nextIdx = 0;
    }
    setState(() {
      _matches = next;
      _activeMatch = nextIdx;
    });
    if (selectCurrent && nextIdx >= 0) {
      _selectMatch(nextIdx);
    }
  }

  void _selectMatch(int index) {
    if (_matches.isEmpty) return;
    final i = index % _matches.length;
    final range = _matches[i < 0 ? i + _matches.length : i];
    setState(() => _activeMatch = i < 0 ? i + _matches.length : i);
    _textCtrl.selection = TextSelection(
      baseOffset: range.start,
      extentOffset: range.end,
    );
  }

  void _stepMatch(int delta) {
    if (_matches.isEmpty) return;
    final base = _activeMatch < 0 ? 0 : _activeMatch;
    final next = (base + delta) % _matches.length;
    _selectMatch(next < 0 ? next + _matches.length : next);
  }

  void _replaceCurrent() {
    if (_readOnly || _matches.isEmpty) return;
    final idx = _activeMatch < 0 ? 0 : _activeMatch;
    final range = _matches[idx];
    final replacement = _replaceCtrl.text;
    final text = _textCtrl.text;
    final updated = text.replaceRange(range.start, range.end, replacement);
    _textCtrl.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(
        offset: range.start + replacement.length,
      ),
    );
    _recomputeMatches(selectCurrent: true);
  }

  void _replaceAll() {
    if (_readOnly || _matches.isEmpty) return;
    final replacement = _replaceCtrl.text;
    final text = _textCtrl.text;
    final buf = StringBuffer();
    var cursor = 0;
    for (final range in _matches) {
      buf.write(text.substring(cursor, range.start));
      buf.write(replacement);
      cursor = range.end;
    }
    buf.write(text.substring(cursor));
    final updated = buf.toString();
    _textCtrl.value = TextEditingValue(
      text: updated,
      selection: TextSelection.collapsed(
        offset: updated.length.clamp(0, updated.length),
      ),
    );
    _recomputeMatches(selectCurrent: false);
  }

  Future<void> _copySensitive() async {
    final text = _textCtrl.text;
    final sel = _textCtrl.selection;
    final hasSelection =
        sel.isValid && !sel.isCollapsed && sel.start >= 0 && sel.end <= text.length;
    final snippet = hasSelection ? sel.textInside(text) : text;
    if (snippet.isEmpty) return;
    await widget.app.secureClipboard.copySensitive(snippet);
    if (!mounted) return;
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        SnackBar(
          content: Text(
            hasSelection
                ? 'Selection copied — clipboard auto-clears in 30s.'
                : 'Note copied — clipboard auto-clears in 30s.',
          ),
          duration: const Duration(seconds: 3),
        ),
      );
  }

  // ---- Build -------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final width = MediaQuery.sizeOf(context).width;
    final canSplit = width >= 840;
    final effectiveMode = (!_isMarkdown && _mode != _EditorMode.edit)
        ? _EditorMode.edit
        : (!canSplit && _mode == _EditorMode.split)
            ? _EditorMode.preview
            : _mode;
    final fileName = _entry.name.split('/').last;
    final badge = textFileBadge(fileName);
    final stats = TextDocumentStats.compute(
      _textCtrl.text,
      _textCtrl.selection,
    );

    return PopScope(
      canPop: false,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop) {
          unawaited(_handleBackRequest());
        }
      },
      child: CallbackShortcuts(
        bindings: <ShortcutActivator, VoidCallback>{
          const SingleActivator(LogicalKeyboardKey.keyS, control: true): () =>
              unawaited(_save()),
          const SingleActivator(LogicalKeyboardKey.keyS, meta: true): () =>
              unawaited(_save()),
          const SingleActivator(LogicalKeyboardKey.keyF, control: true): () =>
              _openFind(withReplace: false),
          const SingleActivator(LogicalKeyboardKey.keyF, meta: true): () =>
              _openFind(withReplace: false),
          const SingleActivator(LogicalKeyboardKey.keyH, control: true): () =>
              _openFind(withReplace: true),
          const SingleActivator(LogicalKeyboardKey.keyH, meta: true): () =>
              _openFind(withReplace: true),
          const SingleActivator(LogicalKeyboardKey.escape): () {
            if (_findVisible) {
              _closeFind();
            }
          },
        },
        child: Scaffold(
          backgroundColor: p.bg,
          appBar: AppBar(
            backgroundColor: p.panel,
            surfaceTintColor: Colors.transparent,
            leading: IconButton(
              icon: const PyxisIcon('arrow-left', size: 20),
              tooltip: 'Close editor',
              onPressed: () => unawaited(_handleBackRequest()),
            ),
            titleSpacing: 4,
            title: Row(
              children: [
                Container(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 6,
                    vertical: 2,
                  ),
                  decoration: BoxDecoration(
                    color: p.accent.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(5),
                    border: Border.all(
                      color: p.accent.withValues(alpha: 0.35),
                    ),
                  ),
                  child: Text(
                    badge,
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 10,
                      fontWeight: FontWeight.w700,
                      color: p.accent,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    fileName,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                if (_isDirty) ...[
                  const SizedBox(width: 6),
                  Tooltip(
                    message: 'Unsaved changes',
                    child: Container(
                      width: 8,
                      height: 8,
                      decoration: BoxDecoration(
                        color: p.warning,
                        shape: BoxShape.circle,
                      ),
                    ),
                  ),
                ],
                if (_readOnly) ...[
                  const SizedBox(width: 8),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 6,
                      vertical: 2,
                    ),
                    decoration: BoxDecoration(
                      color: p.warning.withValues(alpha: 0.14),
                      borderRadius: BorderRadius.circular(5),
                    ),
                    child: Text(
                      'Read-only',
                      style: TextStyle(
                        fontSize: 11,
                        color: p.warning,
                      ),
                    ),
                  ),
                ],
              ],
            ),
            actions: [
              if (_isMarkdown && !_loading && _error == null)
                Padding(
                  padding: const EdgeInsets.symmetric(vertical: 8),
                  child: SegmentedButton<_EditorMode>(
                    showSelectedIcon: false,
                    style: SegmentedButton.styleFrom(
                      visualDensity: VisualDensity.compact,
                      padding: const EdgeInsets.symmetric(horizontal: 10),
                      textStyle: const TextStyle(fontSize: 12),
                    ),
                    segments: [
                      const ButtonSegment(
                        value: _EditorMode.edit,
                        label: Text('Edit'),
                      ),
                      if (canSplit)
                        const ButtonSegment(
                          value: _EditorMode.split,
                          label: Text('Split'),
                        ),
                      const ButtonSegment(
                        value: _EditorMode.preview,
                        label: Text('Preview'),
                      ),
                    ],
                    selected: {effectiveMode},
                    onSelectionChanged: (s) => setState(() => _mode = s.first),
                  ),
                ),
              if (!_loading && _error == null) ...[
                IconButton(
                  icon: const PyxisIcon('copy', size: 18),
                  tooltip: 'Copy (auto-clears in 30s)',
                  onPressed: () => unawaited(_copySensitive()),
                ),
                IconButton(
                  icon: PyxisIcon(
                    'search',
                    size: 18,
                    color: _findVisible ? p.accent : p.text,
                  ),
                  tooltip: 'Find & Replace (Ctrl+F)',
                  onPressed: () {
                    if (_findVisible) {
                      _closeFind();
                    } else {
                      _openFind(withReplace: false);
                    }
                  },
                ),
                PopupMenuButton<String>(
                  tooltip: 'Editor options',
                  icon: const PyxisIcon('sliders-horizontal', size: 18),
                  onSelected: (v) {
                    switch (v) {
                      case 'font':
                        setState(() => _monospace = !_monospace);
                      case 'wrap':
                        setState(() => _wordWrap = !_wordWrap);
                      case 'larger':
                        setState(
                          () => _fontSize = (_fontSize + 1.5).clamp(11.0, 26.0),
                        );
                      case 'smaller':
                        setState(
                          () => _fontSize = (_fontSize - 1.5).clamp(11.0, 26.0),
                        );
                      case 'undo':
                        _undoCtrl.undo();
                      case 'redo':
                        _undoCtrl.redo();
                      case 'export':
                        if (!isPyxisOs && widget.onExportEntry != null) {
                          unawaited(widget.onExportEntry!(_entry));
                        }
                    }
                  },
                  itemBuilder: (_) => [
                    if (!_readOnly) ...[
                      const PopupMenuItem(value: 'undo', child: Text('Undo')),
                      const PopupMenuItem(value: 'redo', child: Text('Redo')),
                      const PopupMenuDivider(),
                    ],
                    PopupMenuItem(
                      value: 'font',
                      child: Text(
                        _monospace
                            ? 'Switch to prose font'
                            : 'Switch to monospace font',
                      ),
                    ),
                    PopupMenuItem(
                      value: 'wrap',
                      child: Text(
                        _wordWrap ? 'Disable word wrap' : 'Enable word wrap',
                      ),
                    ),
                    const PopupMenuItem(
                      value: 'larger',
                      child: Text('Increase font size'),
                    ),
                    const PopupMenuItem(
                      value: 'smaller',
                      child: Text('Decrease font size'),
                    ),
                    if (!isPyxisOs && widget.onExportEntry != null) ...[
                      const PopupMenuDivider(),
                      const PopupMenuItem(
                        value: 'export',
                        child: Text('Export copy…'),
                      ),
                    ],
                  ],
                ),
                if (!_readOnly)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(4, 8, 12, 8),
                    child: FilledButton(
                      onPressed: _isDirty && !_saving
                          ? () => unawaited(_save())
                          : null,
                      style: FilledButton.styleFrom(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 14,
                          vertical: 0,
                        ),
                        minimumSize: const Size(0, 34),
                      ),
                      child: _saving
                          ? SizedBox(
                              width: 14,
                              height: 14,
                              child: CircularProgressIndicator(
                                strokeWidth: 2,
                                color: p.onAccent,
                              ),
                            )
                          : const Text('Save'),
                    ),
                  ),
              ],
            ],
            bottom: PreferredSize(
              preferredSize: const Size.fromHeight(1),
              child: Divider(height: 1, color: p.line),
            ),
          ),
          body: Column(
            children: [
              if (_findVisible && !_loading && _error == null)
                _buildFindReplaceBar(p),
              Expanded(
                child: _buildBody(p, effectiveMode),
              ),
              if (!_loading && _error == null) _buildStatusBar(p, stats),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildFindReplaceBar(PyxisPalette p) {
    final matchLabel = _findCtrl.text.isEmpty
        ? ''
        : _matches.isEmpty
            ? '0 matches'
            : '${(_activeMatch < 0 ? 0 : _activeMatch) + 1} / ${_matches.length}';

    return Container(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
      decoration: BoxDecoration(
        color: p.panel,
        border: Border(bottom: BorderSide(color: p.line)),
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _findCtrl,
                  focusNode: _findFocus,
                  decoration: InputDecoration(
                    isDense: true,
                    hintText: 'Find in document…',
                    prefixIcon: Padding(
                      padding: const EdgeInsets.all(10),
                      child: PyxisIcon(
                        'search',
                        size: 14,
                        color: p.muted,
                      ),
                    ),
                    suffixText: matchLabel.isEmpty ? null : matchLabel,
                    suffixStyle: TextStyle(
                      fontSize: 12,
                      color: p.muted,
                    ),
                  ),
                  onSubmitted: (_) => _stepMatch(1),
                ),
              ),
              const SizedBox(width: 6),
              Tooltip(
                message: 'Match case',
                child: InkWell(
                  borderRadius: BorderRadius.circular(6),
                  onTap: () {
                    setState(() => _caseSensitive = !_caseSensitive);
                    _recomputeMatches(selectCurrent: true);
                  },
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 6,
                    ),
                    decoration: BoxDecoration(
                      color: _caseSensitive
                          ? p.accent.withValues(alpha: 0.2)
                          : p.panel2,
                      borderRadius: BorderRadius.circular(6),
                      border: Border.all(
                        color: _caseSensitive ? p.accent : p.line,
                      ),
                    ),
                    child: Text(
                      'Aa',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: _caseSensitive ? p.accent : p.muted,
                      ),
                    ),
                  ),
                ),
              ),
              IconButton(
                icon: const PyxisIcon('chevron-left', size: 16),
                tooltip: 'Previous match',
                visualDensity: VisualDensity.compact,
                onPressed: _matches.isEmpty ? null : () => _stepMatch(-1),
              ),
              IconButton(
                icon: const PyxisIcon('chevron-right', size: 16),
                tooltip: 'Next match',
                visualDensity: VisualDensity.compact,
                onPressed: _matches.isEmpty ? null : () => _stepMatch(1),
              ),
              if (!_readOnly)
                TextButton(
                  onPressed: () =>
                      setState(() => _replaceVisible = !_replaceVisible),
                  child: Text(_replaceVisible ? 'Hide replace' : 'Replace'),
                ),
              IconButton(
                icon: const PyxisIcon('x', size: 16),
                tooltip: 'Close find bar',
                visualDensity: VisualDensity.compact,
                onPressed: _closeFind,
              ),
            ],
          ),
          if (_replaceVisible && !_readOnly) ...[
            const SizedBox(height: 8),
            Row(
              children: [
                Expanded(
                  child: TextField(
                    controller: _replaceCtrl,
                    decoration: const InputDecoration(
                      isDense: true,
                      hintText: 'Replace with…',
                    ),
                    onSubmitted: (_) => _replaceCurrent(),
                  ),
                ),
                const SizedBox(width: 8),
                OutlinedButton(
                  onPressed: _matches.isEmpty ? null : _replaceCurrent,
                  child: const Text('Replace'),
                ),
                const SizedBox(width: 6),
                OutlinedButton(
                  onPressed: _matches.isEmpty ? null : _replaceAll,
                  child: const Text('Replace all'),
                ),
              ],
            ),
          ],
        ],
      ),
    );
  }

  Widget _buildBody(PyxisPalette p, _EditorMode mode) {
    if (_loading) {
      return const Center(child: CircularProgressIndicator());
    }
    if (_error != null) {
      return Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 440),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                PyxisIcon('file-text', size: 40, color: p.muted),
                const SizedBox(height: 12),
                Text(
                  _error!,
                  textAlign: TextAlign.center,
                  style: TextStyle(color: p.text, fontSize: 15),
                ),
                const SizedBox(height: 16),
                OutlinedButton(
                  onPressed: () => unawaited(_loadContent()),
                  child: const Text('Retry'),
                ),
              ],
            ),
          ),
        ),
      );
    }

    return switch (mode) {
      _EditorMode.edit => _buildEditorPane(p, centered: !_monospace && _wordWrap),
      _EditorMode.preview => PyxisMarkdownPreview(
        markdown: _textCtrl.text,
        fontSize: _fontSize,
      ),
      _EditorMode.split => Row(
        children: [
          Expanded(child: _buildEditorPane(p, centered: false)),
          VerticalDivider(width: 1, color: p.line),
          Expanded(
            child: Container(
              color: p.bg,
              child: PyxisMarkdownPreview(
                markdown: _textCtrl.text,
                fontSize: _fontSize,
              ),
            ),
          ),
        ],
      ),
    };
  }

  Widget _buildEditorPane(PyxisPalette p, {required bool centered}) {
    final textStyle = TextStyle(
      fontFamily: _monospace ? 'monospace' : null,
      fontSize: _fontSize,
      height: 1.65,
      color: p.text,
    );

    final field = TextField(
      controller: _textCtrl,
      undoController: _undoCtrl,
      focusNode: _editorFocus,
      readOnly: _readOnly,
      maxLines: null,
      expands: _wordWrap,
      keyboardType: TextInputType.multiline,
      textAlignVertical: TextAlignVertical.top,
      style: textStyle,
      cursorColor: p.accent,
      decoration: InputDecoration(
        filled: false,
        border: InputBorder.none,
        enabledBorder: InputBorder.none,
        focusedBorder: InputBorder.none,
        contentPadding: const EdgeInsets.symmetric(
          horizontal: 24,
          vertical: 22,
        ),
        hintText: _readOnly
            ? ''
            : _isMarkdown
                ? 'Start writing in Markdown…'
                : 'Start typing…',
        hintStyle: textStyle.copyWith(color: p.muted),
      ),
    );

    if (!_wordWrap) {
      return SingleChildScrollView(
        child: SingleChildScrollView(
          scrollDirection: Axis.horizontal,
          child: ConstrainedBox(
            constraints: BoxConstraints(
              minWidth: MediaQuery.sizeOf(context).width,
              minHeight: MediaQuery.sizeOf(context).height - 120,
            ),
            child: IntrinsicWidth(child: field),
          ),
        ),
      );
    }

    if (centered) {
      return Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 860),
          child: field,
        ),
      );
    }
    return field;
  }

  Widget _buildStatusBar(PyxisPalette p, TextDocumentStats stats) {
    final statusText = _saving
        ? 'Encrypting…'
        : _isDirty
            ? 'Unsaved changes'
            : _justSaved
                ? 'Saved to vault'
                : _readOnly
                    ? 'Read-only'
                    : 'Encrypted in vault';
    final statusColor = _isDirty
        ? p.warning
        : _justSaved
            ? p.success
            : p.muted;

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
      decoration: BoxDecoration(
        color: p.panel,
        border: Border(top: BorderSide(color: p.line)),
      ),
      child: Row(
        children: [
          Expanded(
            child: SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: Row(
                children: [
                  Text(
                    'Ln ${stats.cursorLine}, Col ${stats.cursorCol}',
                    style: TextStyle(
                      fontFamily: 'monospace',
                      fontSize: 11,
                      color: p.muted,
                    ),
                  ),
                  const SizedBox(width: 14),
                  Text(
                    '${stats.words} ${stats.words == 1 ? 'word' : 'words'} · ${stats.lines} ${stats.lines == 1 ? 'line' : 'lines'} · ${formatSize(stats.bytes)}',
                    style: TextStyle(
                      fontSize: 11,
                      color: p.muted,
                    ),
                  ),
                  const SizedBox(width: 14),
                  Text(
                    _monospace ? 'Mono · UTF-8' : 'Prose · UTF-8',
                    style: TextStyle(
                      fontSize: 11,
                      color: p.muted,
                    ),
                  ),
                ],
              ),
            ),
          ),
          const SizedBox(width: 12),
          Text(
            statusText,
            style: TextStyle(
              fontSize: 11,
              fontWeight: FontWeight.w500,
              color: statusColor,
            ),
          ),
        ],
      ),
    );
  }
}
