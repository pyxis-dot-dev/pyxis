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

/// Where the unsaved changes to the note at [path] are kept: a name next to it
/// that is not in [taken].
String draftPathFor(String path, Set<String> taken) {
  final slash = path.lastIndexOf('/');
  final dot = path.lastIndexOf('.');
  final split = dot > slash + 1 ? dot : path.length;
  final (stem, ext) = (path.substring(0, split), path.substring(split));
  for (var n = 1; ; n++) {
    final draft = '$stem (unsaved changes${n == 1 ? '' : ' $n'})$ext';
    if (!taken.contains(draft)) return draft;
  }
}

enum _EditorMode { edit, split, preview }

/// [TextEditingController] subclass that paints all Find & Replace match ranges
/// (and a stronger highlight for the active match) directly inside
/// [buildTextSpan], so highlights stay visible even while the Find input holds
/// focus.
class _FindHighlightTextController extends TextEditingController {
  List<TextRange> _highlights = const [];
  int _activeHighlight = -1;

  List<TextRange> get highlights => _highlights;
  int get activeHighlight => _activeHighlight;

  void setHighlights(List<TextRange> ranges, int activeIndex) {
    final sameLen = ranges.length == _highlights.length;
    var sameRanges = sameLen;
    if (sameLen) {
      for (var i = 0; i < ranges.length; i++) {
        if (ranges[i] != _highlights[i]) {
          sameRanges = false;
          break;
        }
      }
    }
    if (sameRanges && activeIndex == _activeHighlight) return;
    _highlights = ranges;
    _activeHighlight = activeIndex;
    notifyListeners();
  }

  @override
  TextSpan buildTextSpan({
    required BuildContext context,
    TextStyle? style,
    required bool withComposing,
  }) {
    final currentText = text;
    if (_highlights.isEmpty ||
        currentText.isEmpty ||
        (withComposing && value.isComposingRangeValid)) {
      return super.buildTextSpan(
        context: context,
        style: style,
        withComposing: withComposing,
      );
    }

    final p = PyxisPalette.of(context);
    final normalBg = p.accent.withValues(alpha: 0.22);
    final activeBg = p.accent.withValues(alpha: 0.48);

    final children = <InlineSpan>[];
    var cursor = 0;
    for (var i = 0; i < _highlights.length; i++) {
      final r = _highlights[i];
      final start = r.start.clamp(0, currentText.length);
      final end = r.end.clamp(0, currentText.length);
      if (start < cursor || start >= end) continue;
      if (start > cursor) {
        children.add(TextSpan(text: currentText.substring(cursor, start)));
      }
      final isActive = i == _activeHighlight;
      children.add(
        TextSpan(
          text: currentText.substring(start, end),
          style: TextStyle(
            backgroundColor: isActive ? activeBg : normalBg,
            color: isActive ? p.text : null,
            fontWeight: isActive ? FontWeight.w600 : null,
          ),
        ),
      );
      cursor = end;
    }
    if (cursor < currentText.length) {
      children.add(TextSpan(text: currentText.substring(cursor)));
    }
    return TextSpan(style: style, children: children);
  }
}

/// Modern, distraction-free in-vault plain text & Markdown editor.
///
/// Security invariants:
/// * Plaintext lives strictly in memory while the vault is unlocked and is
///   wiped immediately on vault Lock or screen disposal. Unsaved changes are
///   first kept in the vault, in a file next to the note.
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
  final _FindHighlightTextController _textCtrl =
      _FindHighlightTextController();
  final UndoHistoryController _undoCtrl = UndoHistoryController();
  final ScrollController _editorScrollCtrl = ScrollController();
  final TextEditingController _findCtrl = TextEditingController();
  final TextEditingController _replaceCtrl = TextEditingController();
  final FocusNode _editorFocus = FocusNode();
  final FocusNode _findFocus = FocusNode();

  late FfiEntryInfo _entry;
  String _savedText = '';
  String _lastText = '';
  String _previewMarkdown = '';
  TextDocumentStats _stats = const TextDocumentStats(
    lines: 1,
    words: 0,
    characters: 0,
    bytes: 0,
    cursorLine: 1,
    cursorCol: 1,
  );
  bool _loading = true;
  bool _saving = false;
  bool _justSaved = false;
  bool _popped = false;
  bool _wasDirty = false;
  bool _autoLockWarning = false;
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
  Timer? _debounceTimer;
  late final VoidCallback _stopKeeping;
  Future<bool>? _saveRunning;

  /// The file with the changes that were not saved when the app was left.
  FfiEntryInfo? _draft;

  bool get _readOnly => widget.app.vaultInfo?.readOnly ?? false;
  bool get _isMarkdown => isMarkdownFileName(_entry.name);
  bool get _isDirty => !_loading && _error == null && _textCtrl.text != _savedText;

  @override
  void initState() {
    super.initState();
    _entry = widget.entry;
    _monospace = !_isMarkdown && !_entry.name.toLowerCase().endsWith('.txt');
    _autoLockWarning = widget.app.autoLock.isWarning;
    _stopKeeping = widget.app.keepBeforeLock(_keepDraft);
    widget.app.addListener(_onAppStateChanged);
    widget.app.autoLock.addListener(_onAutoLockChanged);
    _textCtrl.addListener(_onTextOrSelectionChanged);
    _findCtrl.addListener(_recomputeMatches);

    if (widget.initialContent != null) {
      final initial = widget.initialContent!;
      _savedText = initial;
      _lastText = initial;
      _previewMarkdown = initial;
      _textCtrl.text = initial;
      _loading = false;
      _applyInitialJump();
      _stats = TextDocumentStats.compute(_textCtrl.text, _textCtrl.selection);
      _wasDirty = false;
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
        _textCtrl.setHighlights(_matches, _activeMatch);
        final match = _matches[targetIdx];
        _textCtrl.selection = TextSelection(
          baseOffset: match.start,
          extentOffset: match.end,
        );
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted) _scrollToOffset(match.start);
        });
        return;
      }
    }
    final line = widget.initialLine;
    if (line != null && line > 1 && text.isNotEmpty) {
      final offset = _offsetForLine(text, line);
      _textCtrl.selection = TextSelection.collapsed(offset: offset);
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted) _scrollToOffset(offset);
      });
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
    _debounceTimer?.cancel();
    _stopKeeping();
    widget.app.removeListener(_onAppStateChanged);
    widget.app.autoLock.removeListener(_onAutoLockChanged);
    _textCtrl.removeListener(_onTextOrSelectionChanged);
    _findCtrl.removeListener(_recomputeMatches);
    _wipePlaintext();
    _textCtrl.dispose();
    _undoCtrl.dispose();
    _editorScrollCtrl.dispose();
    _findCtrl.dispose();
    _replaceCtrl.dispose();
    _editorFocus.dispose();
    _findFocus.dispose();
    super.dispose();
  }

  void _wipePlaintext() {
    _savedText = '';
    _lastText = '';
    _previewMarkdown = '';
    _matches = const [];
    _activeMatch = -1;
    _textCtrl.setHighlights(const [], -1);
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

  void _onAutoLockChanged() {
    final warn = widget.app.autoLock.isWarning;
    if (warn != _autoLockWarning && mounted) {
      setState(() => _autoLockWarning = warn);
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
    final currentText = _textCtrl.text;
    final textChanged = currentText != _lastText;
    if (textChanged) {
      _lastText = currentText;
      if (_findVisible && _findCtrl.text.isNotEmpty) {
        _recomputeMatches(selectCurrent: false);
      }
      if (_justSaved && currentText != _savedText) {
        _justSaved = false;
      }
    }
    final dirtyNow = _isDirty;
    if (dirtyNow != _wasDirty) {
      _wasDirty = dirtyNow;
      setState(() {});
    }
    _debounceTimer?.cancel();
    _debounceTimer = Timer(const Duration(milliseconds: 100), () {
      if (!mounted) return;
      setState(() {
        _stats = TextDocumentStats.compute(_textCtrl.text, _textCtrl.selection);
        _previewMarkdown = _textCtrl.text;
      });
    });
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
      _lastText = content;
      _previewMarkdown = content;
      _textCtrl.value = TextEditingValue(
        text: content,
        selection: const TextSelection.collapsed(offset: 0),
      );
      _applyInitialJump();
      _stats = TextDocumentStats.compute(_textCtrl.text, _textCtrl.selection);
      _wasDirty = false;
      setState(() => _loading = false);
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _error = PyxisUiError.from(e).message;
      });
    }
  }

  /// Called before the vault locks. The note itself stays as it was saved: the
  /// user did not say that these changes are to replace it.
  Future<bool> _keepDraft() async {
    await _saveRunning;
    if (!mounted || _readOnly || !_isDirty) return false;
    final backend = widget.app.backend;
    final text = _textCtrl.text;
    final draft = _draft;
    if (draft != null) {
      _draft = await backend.saveTextFile(entryId: draft.id, content: text);
    } else {
      final taken = {
        ...?widget.app.entryList?.entries.map((e) => e.name),
        ...?widget.app.entryList?.folders,
      };
      final path = draftPathFor(_entry.name, taken);
      final slash = path.lastIndexOf('/');
      _draft = await backend.createTextFile(
        folder: slash < 0 ? '' : path.substring(0, slash),
        fileName: path.substring(slash + 1),
        content: text,
      );
    }
    return true;
  }

  /// The changes are in the note now, or the user does not want them.
  Future<void> _dropDraft() async {
    final draft = _draft;
    if (draft == null) return;
    _draft = null;
    await widget.app.backend.fmDelete([FfiItemRef.entry(id: draft.id)]);
  }

  Future<bool> _save() => _saveRunning ??= _saveNow().whenComplete(() {
    _saveRunning = null;
  });

  Future<bool> _saveNow() async {
    if (_readOnly || _saving || _loading || _error != null) return false;
    if (!_isDirty) return true;

    final snapshot = _textCtrl.text;
    setState(() => _saving = true);
    try {
      final updated = await widget.app.backend.saveTextFile(
        entryId: _entry.id,
        content: snapshot,
      );
      await _dropDraft();
      if (!mounted) return false;
      _savedText = snapshot;
      _entry = updated;
      _wasDirty = _isDirty;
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
    } else {
      try {
        await _dropDraft();
        unawaited(widget.app.refreshVault());
      } catch (e) {
        widget.app.setError(e);
      }
      if (!mounted || _popped) return;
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
    _textCtrl.setHighlights(const [], -1);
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
    _textCtrl.setHighlights(next, nextIdx);
    if (selectCurrent && nextIdx >= 0) {
      _selectMatch(nextIdx);
    }
  }

  void _scrollToOffset(int offset) {
    if (!_editorScrollCtrl.hasClients) return;
    final text = _textCtrl.text;
    final clampedOffset = offset.clamp(0, text.length);
    var lineIndex = 0;
    for (var i = 0; i < clampedOffset; i++) {
      if (text.codeUnitAt(i) == 0x0A) lineIndex++;
    }
    final lineHeight = _fontSize * 1.65;
    final pos = _editorScrollCtrl.position;
    final target = (lineIndex * lineHeight - pos.viewportDimension * 0.3)
        .clamp(0.0, pos.maxScrollExtent);
    if (widget.app.reducedMotion) {
      _editorScrollCtrl.jumpTo(target);
    } else {
      unawaited(
        _editorScrollCtrl.animateTo(
          target,
          duration: const Duration(milliseconds: 160),
          curve: Curves.easeOut,
        ),
      );
    }
  }

  void _selectMatch(int index) {
    if (_matches.isEmpty) return;
    final i = index % _matches.length;
    final normalized = i < 0 ? i + _matches.length : i;
    final range = _matches[normalized];
    setState(() => _activeMatch = normalized);
    _textCtrl.setHighlights(_matches, normalized);
    _textCtrl.selection = TextSelection(
      baseOffset: range.start,
      extentOffset: range.end,
    );
    _scrollToOffset(range.start);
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

  void _setMode(_EditorMode next) {
    setState(() {
      _mode = next;
      if (next != _EditorMode.edit) {
        _previewMarkdown = _textCtrl.text;
      }
    });
  }

  void _handleMenuAction(String v) {
    switch (v) {
      case 'find':
        if (_findVisible) {
          _closeFind();
        } else {
          _openFind(withReplace: false);
        }
      case 'copy':
        unawaited(_copySensitive());
      case 'font':
        setState(() => _monospace = !_monospace);
      case 'wrap':
        setState(() => _wordWrap = !_wordWrap);
      case 'larger':
        setState(() => _fontSize = (_fontSize + 1.5).clamp(11.0, 26.0));
      case 'smaller':
        setState(() => _fontSize = (_fontSize - 1.5).clamp(11.0, 26.0));
      case 'undo':
        _undoCtrl.undo();
      case 'redo':
        _undoCtrl.redo();
      case 'export':
        if (!isPyxisOs && widget.onExportEntry != null) {
          unawaited(widget.onExportEntry!(_entry));
        }
    }
  }

  List<PopupMenuEntry<String>> _buildOptionsMenuItems({
    required bool includeCompactActions,
  }) {
    return [
      if (includeCompactActions) ...[
        PopupMenuItem(
          value: 'find',
          child: Text(_findVisible ? 'Close Find & Replace' : 'Find & Replace'),
        ),
        const PopupMenuItem(
          value: 'copy',
          child: Text('Copy (auto-clears in 30s)'),
        ),
        const PopupMenuDivider(),
      ],
      if (!_readOnly) ...[
        const PopupMenuItem(value: 'undo', child: Text('Undo')),
        const PopupMenuItem(value: 'redo', child: Text('Redo')),
        const PopupMenuDivider(),
      ],
      PopupMenuItem(
        value: 'font',
        child: Text(
          _monospace ? 'Switch to prose font' : 'Switch to monospace font',
        ),
      ),
      PopupMenuItem(
        value: 'wrap',
        child: Text(_wordWrap ? 'Disable word wrap' : 'Enable word wrap'),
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
    ];
  }

  // ---- Build -------------------------------------------------------------

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final width = MediaQuery.sizeOf(context).width;
    final isNarrow = width < 600;
    final isExtraNarrow = width < 460;
    final canSplit = width >= 840;
    final effectiveMode = (!_isMarkdown && _mode != _EditorMode.edit)
        ? _EditorMode.edit
        : (!canSplit && _mode == _EditorMode.split)
            ? _EditorMode.preview
            : _mode;
    final fileName = _entry.name.split('/').last;
    final badge = textFileBadge(fileName);
    final stats = _stats;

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
            } else {
              unawaited(_handleBackRequest());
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
                if (!isExtraNarrow) ...[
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
                ],
                Expanded(
                  child: Text(
                    fileName,
                    maxLines: 1,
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
                if (_readOnly && !isExtraNarrow) ...[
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
            actions: isNarrow
                ? [
                    if (_isMarkdown && !_loading && _error == null)
                      IconButton(
                        icon: PyxisIcon(
                          effectiveMode == _EditorMode.preview
                              ? 'pencil'
                              : 'eye',
                          size: 18,
                          color: effectiveMode == _EditorMode.preview
                              ? p.accent
                              : p.text,
                        ),
                        tooltip: effectiveMode == _EditorMode.preview
                            ? 'Edit'
                            : 'Preview',
                        visualDensity: VisualDensity.compact,
                        onPressed: () => _setMode(
                          effectiveMode == _EditorMode.preview
                              ? _EditorMode.edit
                              : _EditorMode.preview,
                        ),
                      ),
                    if (!_loading && _error == null && !_readOnly)
                      Padding(
                        padding: const EdgeInsets.symmetric(vertical: 9),
                        child: FilledButton(
                          onPressed: _isDirty && !_saving
                              ? () => unawaited(_save())
                              : null,
                          style: FilledButton.styleFrom(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 0,
                            ),
                            minimumSize: const Size(0, 32),
                            tapTargetSize: MaterialTapTargetSize.shrinkWrap,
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
                    if (!_loading && _error == null)
                      PopupMenuButton<String>(
                        tooltip: 'Editor options',
                        icon: const PyxisIcon('sliders-horizontal', size: 18),
                        onSelected: _handleMenuAction,
                        itemBuilder: (_) => _buildOptionsMenuItems(
                          includeCompactActions: true,
                        ),
                      ),
                  ]
                : [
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
                          onSelectionChanged: (s) => _setMode(s.first),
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
                        onSelected: _handleMenuAction,
                        itemBuilder: (_) => _buildOptionsMenuItems(
                          includeCompactActions: false,
                        ),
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
              if (_isDirty && _autoLockWarning && !_loading && _error == null)
                _buildAutoLockWarningBar(p),
              if (_findVisible && !_loading && _error == null)
                _buildFindReplaceBar(p, isNarrow: isNarrow),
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

  Widget _buildAutoLockWarningBar(PyxisPalette p) {
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
      decoration: BoxDecoration(
        color: p.warning.withValues(alpha: 0.16),
        border: Border(bottom: BorderSide(color: p.warning.withValues(alpha: 0.45))),
      ),
      child: Row(
        children: [
          PyxisIcon('lock', size: 16, color: p.warning),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Not saved yet. When the vault locks, your changes are kept in a new note',
              style: TextStyle(
                fontSize: 12,
                fontWeight: FontWeight.w600,
                color: p.text,
              ),
            ),
          ),
          const SizedBox(width: 8),
          if (!_readOnly)
            FilledButton(
              onPressed: _saving ? null : () => unawaited(_save()),
              style: FilledButton.styleFrom(
                padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 0),
                minimumSize: const Size(0, 30),
                tapTargetSize: MaterialTapTargetSize.shrinkWrap,
              ),
              child: const Text('Save now', style: TextStyle(fontSize: 12)),
            ),
        ],
      ),
    );
  }

  Widget _buildFindReplaceBar(PyxisPalette p, {required bool isNarrow}) {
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
                  enableIMEPersonalizedLearning: false,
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
                  onEditingComplete: () {},
                  onSubmitted: (_) => _stepMatch(1),
                ),
              ),
              const SizedBox(width: 4),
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
                      horizontal: 7,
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
                constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
                padding: EdgeInsets.zero,
                onPressed: _matches.isEmpty ? null : () => _stepMatch(-1),
              ),
              IconButton(
                icon: const PyxisIcon('chevron-right', size: 16),
                tooltip: 'Next match',
                visualDensity: VisualDensity.compact,
                constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
                padding: EdgeInsets.zero,
                onPressed: _matches.isEmpty ? null : () => _stepMatch(1),
              ),
              if (!_readOnly)
                TextButton(
                  style: TextButton.styleFrom(
                    padding: EdgeInsets.symmetric(
                      horizontal: isNarrow ? 6 : 10,
                    ),
                    minimumSize: const Size(0, 32),
                    tapTargetSize: MaterialTapTargetSize.shrinkWrap,
                  ),
                  onPressed: () =>
                      setState(() => _replaceVisible = !_replaceVisible),
                  child: Text(
                    isNarrow
                        ? (_replaceVisible ? 'Hide' : 'Replace')
                        : (_replaceVisible ? 'Hide replace' : 'Replace'),
                  ),
                ),
              IconButton(
                icon: const PyxisIcon('x', size: 16),
                tooltip: 'Close find bar',
                visualDensity: VisualDensity.compact,
                constraints: const BoxConstraints(minWidth: 32, minHeight: 32),
                padding: EdgeInsets.zero,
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
                    enableIMEPersonalizedLearning: false,
                    controller: _replaceCtrl,
                    decoration: const InputDecoration(
                      isDense: true,
                      hintText: 'Replace with…',
                    ),
                    onEditingComplete: () {},
                    onSubmitted: (_) => _replaceCurrent(),
                  ),
                ),
                const SizedBox(width: 6),
                OutlinedButton(
                  style: OutlinedButton.styleFrom(
                    padding: EdgeInsets.symmetric(
                      horizontal: isNarrow ? 8 : 12,
                    ),
                    minimumSize: const Size(0, 34),
                  ),
                  onPressed: _matches.isEmpty ? null : _replaceCurrent,
                  child: const Text('Replace'),
                ),
                const SizedBox(width: 6),
                OutlinedButton(
                  style: OutlinedButton.styleFrom(
                    padding: EdgeInsets.symmetric(
                      horizontal: isNarrow ? 8 : 12,
                    ),
                    minimumSize: const Size(0, 34),
                  ),
                  onPressed: _matches.isEmpty ? null : _replaceAll,
                  child: Text(isNarrow ? 'All' : 'Replace all'),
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
        markdown: _previewMarkdown,
        fontSize: _fontSize,
        secureClipboard: widget.app.secureClipboard,
      ),
      _EditorMode.split => Row(
        children: [
          Expanded(child: _buildEditorPane(p, centered: false)),
          VerticalDivider(width: 1, color: p.line),
          Expanded(
            child: Container(
              color: p.bg,
              child: PyxisMarkdownPreview(
                markdown: _previewMarkdown,
                fontSize: _fontSize,
                secureClipboard: widget.app.secureClipboard,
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
      enableIMEPersonalizedLearning: false,
      controller: _textCtrl,
      undoController: _undoCtrl,
      scrollController: _wordWrap ? _editorScrollCtrl : null,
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
      return LayoutBuilder(
        builder: (context, constraints) {
          return SingleChildScrollView(
            controller: _editorScrollCtrl,
            child: SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              child: ConstrainedBox(
                constraints: BoxConstraints(
                  minWidth: constraints.maxWidth,
                  minHeight: constraints.maxHeight,
                ),
                child: IntrinsicWidth(child: field),
              ),
            ),
          );
        },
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
    final statsSummary =
        'Ln ${stats.cursorLine}, Col ${stats.cursorCol} · '
        '${stats.words} ${stats.words == 1 ? 'word' : 'words'} · '
        '${stats.lines} ${stats.lines == 1 ? 'line' : 'lines'} · '
        '${formatSize(stats.bytes)} · '
        '${_monospace ? 'Mono' : 'Prose'} · UTF-8';

    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
      decoration: BoxDecoration(
        color: p.panel,
        border: Border(top: BorderSide(color: p.line)),
      ),
      child: Row(
        children: [
          Expanded(
            child: Text(
              statsSummary,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11,
                color: p.muted,
              ),
            ),
          ),
          const SizedBox(width: 12),
          Flexible(
            flex: 0,
            child: Text(
              statusText,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontSize: 11,
                fontWeight: FontWeight.w500,
                color: statusColor,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
