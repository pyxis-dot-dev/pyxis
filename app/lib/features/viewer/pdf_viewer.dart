import 'dart:async';
import 'dart:collection';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Bounded in-memory LRU cache for rendered PDF page PNG bytes.
///
/// Zero-fills every `Uint8List` buffer on eviction and [clear], and fences
/// in-flight renders with a monotonic [generation] counter so pages completing
/// after close or vault Lock are discarded and wiped immediately.
class PdfPageByteCache {
  PdfPageByteCache({
    this.maxPages = 8,
    this.maxBytes = 24 * 1024 * 1024,
  });

  final int maxPages;
  final int maxBytes;

  final LinkedHashMap<String, Uint8List> _entries = LinkedHashMap();
  int _totalBytes = 0;
  int _generation = 0;

  int get generation => _generation;
  int get length => _entries.length;
  int get totalBytes => _totalBytes;

  Uint8List? get(String key) {
    final existing = _entries.remove(key);
    if (existing == null) return null;
    _entries[key] = existing;
    return existing;
  }

  void put(String key, Uint8List bytes) {
    final prev = _entries.remove(key);
    if (prev != null) {
      _totalBytes -= prev.length;
      _wipe(prev);
    }
    if (bytes.length > maxBytes) {
      return;
    }
    _entries[key] = bytes;
    _totalBytes += bytes.length;

    while ((_entries.length > maxPages || _totalBytes > maxBytes) &&
        _entries.isNotEmpty) {
      final oldestKey = _entries.keys.first;
      final removed = _entries.remove(oldestKey);
      if (removed != null) {
        _totalBytes -= removed.length;
        _wipe(removed);
      }
    }
  }

  void clear({bool clearFlutterImageCache = true}) {
    _generation++;
    for (final bytes in _entries.values) {
      _wipe(bytes);
    }
    _entries.clear();
    _totalBytes = 0;

    if (clearFlutterImageCache) {
      try {
        final imageCache = PaintingBinding.instance.imageCache;
        imageCache.clear();
        imageCache.clearLiveImages();
      } catch (_) {}
    }
  }

  static void _wipe(Uint8List bytes) {
    try {
      bytes.fillRange(0, bytes.length, 0);
    } catch (_) {
      // Unmodifiable Uint8List views cannot be overwritten in-place.
    }
  }
}

/// Color matrix for dark-mode reading invert (pure GPU filter, zero extra RAM).
const ColorFilter _kDarkReadingInvertFilter = ColorFilter.matrix(<double>[
  -0.92, 0, 0, 0, 238,
  0, -0.92, 0, 0, 238,
  0, 0, -0.92, 0, 238,
  0, 0, 0, 1, 0,
]);

String _leafName(String path) {
  final idx = path.lastIndexOf('/');
  return idx >= 0 ? path.substring(idx + 1) : path;
}

/// Secure, offline, in-vault PDF viewer backed by Rust's pure-Rust `hayro`
/// renderer.
///
/// Security guarantees:
/// - Raw decrypted PDF bytes never leave Rust memory (`Zeroizing<Vec<u8>>`).
/// - Zero plaintext temp files, zero JS/XFA, zero clickable external links,
///   and zero system clipboard writes.
/// - Immediately closes, wipes cached page bitmaps, and pops on vault Lock.
class PdfViewerScreen extends StatefulWidget {
  const PdfViewerScreen({
    super.key,
    required this.app,
    required FfiEntryInfo this.entry,
    this.onExportEntry,
  }) : title = null,
       opener = null;

  /// A PDF that is not a vault entry (a file inside a disc image): [opener]
  /// opens it in the Rust PDF session; there is nothing to export.
  const PdfViewerScreen.withOpener({
    super.key,
    required this.app,
    required String this.title,
    required Future<FfiPdfOpenResult> Function(String? password) this.opener,
  }) : entry = null,
       onExportEntry = null;

  final PyxisAppController app;
  final FfiEntryInfo? entry;
  final String? title;
  final Future<FfiPdfOpenResult> Function(String? password)? opener;
  final Future<void> Function(FfiEntryInfo entry)? onExportEntry;

  @override
  State<PdfViewerScreen> createState() => _PdfViewerScreenState();
}

class _PdfViewerScreenState extends State<PdfViewerScreen> {
  final PdfPageByteCache _cache = PdfPageByteCache();
  final Map<String, Future<Uint8List?>> _inflight = {};
  final TextEditingController _passCtrl = TextEditingController();
  final TextEditingController _searchCtrl = TextEditingController();
  final FocusNode _focusNode = FocusNode();
  final TransformationController _zoomCtrl = TransformationController();
  final PageController _pageCtrl = PageController();

  FfiPdfOpenResult? _doc;
  bool _loading = true;
  bool _obscurePassword = true;
  bool _passwordSubmitting = false;
  String? _error;

  int _currentPage = 0;
  int _quarterTurns = 0;
  bool _invertColors = false;
  double _zoomScale = 1.0;

  bool _searchVisible = false;
  bool _searching = false;
  bool _popped = false;
  List<FfiPdfSearchHit> _searchHits = const [];
  String? _searchError;

  @override
  void initState() {
    super.initState();
    widget.app.addListener(_onAppStateChanged);
    _zoomCtrl.addListener(_onZoomChanged);
    unawaited(_openDocument());
  }

  @override
  void dispose() {
    widget.app.removeListener(_onAppStateChanged);
    _zoomCtrl.removeListener(_onZoomChanged);
    final tok = _doc?.docToken;
    _doc = null;
    _inflight.clear();
    _cache.clear();
    if (tok != null) {
      unawaited(widget.app.backend.closePdf(docToken: tok).catchError((_) {}));
    }
    _passCtrl.clear();
    _searchCtrl.clear();
    _passCtrl.dispose();
    _searchCtrl.dispose();
    _focusNode.dispose();
    _zoomCtrl.dispose();
    _pageCtrl.dispose();
    super.dispose();
  }

  void _onAppStateChanged() {
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      final tok = _doc?.docToken;
      _doc = null;
      _inflight.clear();
      _cache.clear();
      if (tok != null) {
        unawaited(
          widget.app.backend.closePdf(docToken: tok).catchError((_) {}),
        );
      }
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    }
  }

  void _onZoomChanged() {
    final s = _zoomCtrl.value.getMaxScaleOnAxis();
    if ((s - _zoomScale).abs() >= 0.35) {
      setState(() => _zoomScale = s.clamp(1.0, 4.0));
    }
  }

  Future<void> _openDocument({String? password}) async {
    final hadPassword = password != null && password.isNotEmpty;
    setState(() {
      if (hadPassword) {
        _passwordSubmitting = true;
      } else {
        _loading = true;
      }
      _error = null;
    });

    try {
      final opener = widget.opener;
      final opened = opener != null
          ? await opener(password)
          : await widget.app.backend.openPdf(
              entryId: widget.entry!.id,
              password: password,
            );
      if (!mounted) {
        if (opened.docToken != null) {
          unawaited(
            widget.app.backend
                .closePdf(docToken: opened.docToken)
                .catchError((_) {}),
          );
        }
        return;
      }
      if (!opened.passwordRequired) {
        _passCtrl.clear();
      }
      setState(() {
        _doc = opened;
        _loading = false;
        _passwordSubmitting = false;
        _currentPage = 0;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _loading = false;
        _passwordSubmitting = false;
        _error = PyxisUiError.from(e).message;
      });
    }
  }

  int _bucketWidthPx(double logicalWidth, double dpr) {
    final boost = _zoomScale >= 2.2 ? 2.5 : (_zoomScale >= 1.4 ? 1.75 : 1.0);
    final raw = (logicalWidth * dpr * boost).round();
    // Bucket to 160 px increments so slight layout jitters hit the cache.
    final bucket = ((raw + 159) ~/ 160) * 160;
    return bucket.clamp(320, 3600);
  }

  Future<Uint8List?> _loadPage(int pageIndex, int targetWidthPx) {
    final tok = _doc?.docToken;
    if (tok == null) return Future.value(null);

    final key = '$tok:$pageIndex:$targetWidthPx';
    final hit = _cache.get(key);
    if (hit != null) return Future.value(hit);

    final pending = _inflight[key];
    if (pending != null) return pending;

    final gen = _cache.generation;
    final future = () async {
      try {
        final media = await widget.app.backend.renderPdfPage(
          docToken: tok,
          pageIndex: pageIndex,
          targetWidthPx: targetWidthPx,
        );
        if (!mounted || _cache.generation != gen || _doc?.docToken != tok) {
          try {
            media.bytes.fillRange(0, media.bytes.length, 0);
          } catch (_) {}
          return null;
        }
        _cache.put(key, media.bytes);
        return media.bytes;
      } finally {
        _inflight.remove(key);
      }
    }();

    _inflight[key] = future;
    return future;
  }

  void _goToPage(int index) {
    final count = _doc?.pageCount ?? 0;
    if (count <= 0) return;
    final clamped = index.clamp(0, count - 1);
    widget.app.autoLock.recordActivity();
    _zoomCtrl.value = Matrix4.identity();
    setState(() {
      _currentPage = clamped;
      _zoomScale = 1.0;
    });
    if (_pageCtrl.hasClients) {
      _pageCtrl.jumpToPage(clamped);
    }
  }

  Future<void> _showJumpToPageDialog() async {
    final count = _doc?.pageCount ?? 0;
    if (count <= 1) return;
    final ctrl = TextEditingController(text: '${_currentPage + 1}');
    final chosen = await showDialog<int>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Go to page'),
        content: TextField(
          controller: ctrl,
          autofocus: true,
          keyboardType: TextInputType.number,
          decoration: InputDecoration(
            labelText: 'Page number (1–$count)',
          ),
          onSubmitted: (v) {
            final parsed = int.tryParse(v.trim());
            if (parsed != null && parsed >= 1 && parsed <= count) {
              Navigator.of(ctx).pop(parsed - 1);
            }
          },
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () {
              final parsed = int.tryParse(ctrl.text.trim());
              if (parsed != null && parsed >= 1 && parsed <= count) {
                Navigator.of(ctx).pop(parsed - 1);
              }
            },
            child: const Text('Go'),
          ),
        ],
      ),
    );
    ctrl.dispose();
    if (chosen != null && mounted) {
      _goToPage(chosen);
    }
  }

  Future<void> _runSearch() async {
    final tok = _doc?.docToken;
    final query = _searchCtrl.text.trim();
    if (tok == null) return;
    if (query.isEmpty) {
      setState(() {
        _searchHits = const [];
        _searchError = null;
      });
      return;
    }
    widget.app.autoLock.recordActivity();
    setState(() {
      _searching = true;
      _searchError = null;
    });
    try {
      final hits = await widget.app.backend.searchPdf(
        docToken: tok,
        query: query,
      );
      if (!mounted || _doc?.docToken != tok) return;
      setState(() {
        _searching = false;
        _searchHits = hits;
      });
      if (hits.isNotEmpty) {
        _goToPage(hits.first.pageIndex);
      }
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _searching = false;
        _searchError = PyxisUiError.from(e).message;
      });
    }
  }

  KeyEventResult _handleKey(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    final key = event.logicalKey;
    if (key == LogicalKeyboardKey.escape) {
      if (_searchVisible) {
        setState(() {
          _searchVisible = false;
          _searchHits = const [];
          _searchError = null;
        });
      } else {
        Navigator.of(context).pop();
      }
      return KeyEventResult.handled;
    }
    if (_doc?.docToken == null) return KeyEventResult.ignored;
    if (key == LogicalKeyboardKey.arrowRight ||
        key == LogicalKeyboardKey.pageDown) {
      _goToPage(_currentPage + 1);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.arrowLeft ||
        key == LogicalKeyboardKey.pageUp) {
      _goToPage(_currentPage - 1);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.home) {
      _goToPage(0);
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.end) {
      _goToPage((_doc?.pageCount ?? 1) - 1);
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final doc = _doc;
    final hasDoc = doc != null && doc.docToken != null && !doc.passwordRequired;
    final pageCount = doc?.pageCount ?? 0;

    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => widget.app.autoLock.recordActivity(),
      child: Focus(
        focusNode: _focusNode,
        autofocus: true,
        onKeyEvent: _handleKey,
        child: Scaffold(
          backgroundColor: p.bg,
          appBar: AppBar(
            titleSpacing: 4,
            title: Row(
              children: [
                PyxisIcon('file-pdf', size: 18, color: p.accent),
                const SizedBox(width: 8),
                Flexible(
                  child: Text(
                    widget.title ?? _leafName(widget.entry!.name),
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(
                      fontSize: 15,
                      fontWeight: FontWeight.w600,
                    ),
                  ),
                ),
                if (doc?.encrypted ?? false) ...[
                  const SizedBox(width: 6),
                  Tooltip(
                    message: 'Password-protected PDF',
                    child: PyxisIcon(
                      'lock',
                      size: 14,
                      color: p.muted,
                    ),
                  ),
                ],
              ],
            ),
            actions: [
              if (hasDoc) ...[
                TextButton(
                  onPressed: pageCount > 1 ? _showJumpToPageDialog : null,
                  child: Text(
                    '${_currentPage + 1} / $pageCount',
                    style: TextStyle(
                      fontWeight: FontWeight.w600,
                      color: p.text,
                    ),
                  ),
                ),
                IconButton(
                  icon: const PyxisIcon('search', size: 19),
                  tooltip: 'Search inside PDF',
                  onPressed: () {
                    setState(() => _searchVisible = !_searchVisible);
                  },
                ),
                IconButton(
                  icon: const PyxisIcon('rotate-cw', size: 19),
                  tooltip: 'Rotate page',
                  onPressed: () {
                    widget.app.autoLock.recordActivity();
                    setState(() => _quarterTurns = (_quarterTurns + 1) % 4);
                  },
                ),
                IconButton(
                  icon: PyxisIcon(
                    _invertColors ? 'eye-off' : 'eye',
                    size: 19,
                    color: _invertColors ? p.accent : p.text,
                  ),
                  tooltip: _invertColors
                      ? 'Standard page colors'
                      : 'Dark reading invert',
                  onPressed: () {
                    widget.app.autoLock.recordActivity();
                    setState(() => _invertColors = !_invertColors);
                  },
                ),
              ],
              if (!isPyxisOs &&
                  widget.onExportEntry != null &&
                  widget.entry != null)
                IconButton(
                  icon: const PyxisIcon('folder-up', size: 19),
                  tooltip: 'Export PDF',
                  onPressed: () =>
                      unawaited(widget.onExportEntry!(widget.entry!)),
                ),
            ],
          ),
          body: Column(
            children: [
              if (hasDoc && _searchVisible) _buildSearchBar(p),
              Expanded(child: _buildBody(p)),
              if (hasDoc && pageCount > 1) _buildBottomBar(p, pageCount),
            ],
          ),
        ),
      ),
    );
  }

  Widget _buildSearchBar(PyxisPalette p) {
    return Container(
      padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
      decoration: BoxDecoration(
        color: p.panel,
        border: Border(bottom: BorderSide(color: p.line)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: TextField(
                  controller: _searchCtrl,
                  autofocus: true,
                  decoration: InputDecoration(
                    isDense: true,
                    hintText: 'Search text inside this PDF…',
                    prefixIcon: Padding(
                      padding: const EdgeInsets.all(10),
                      child: PyxisIcon(
                        'search',
                        size: 15,
                        color: p.muted,
                      ),
                    ),
                  ),
                  onSubmitted: (_) => unawaited(_runSearch()),
                ),
              ),
              const SizedBox(width: 8),
              FilledButton(
                onPressed: _searching ? null : () => unawaited(_runSearch()),
                child: Text(_searching ? 'Searching…' : 'Find'),
              ),
              IconButton(
                icon: const PyxisIcon('x', size: 16),
                tooltip: 'Close search',
                onPressed: () {
                  setState(() {
                    _searchVisible = false;
                    _searchHits = const [];
                    _searchError = null;
                  });
                },
              ),
            ],
          ),
          if (_searchError != null) ...[
            const SizedBox(height: 6),
            Text(
              _searchError!,
              style: TextStyle(color: p.danger, fontSize: 12),
            ),
          ] else if (!_searching && _searchCtrl.text.trim().isNotEmpty) ...[
            const SizedBox(height: 6),
            if (_searchHits.isEmpty)
              Text(
                'No matching text found.',
                style: TextStyle(color: p.muted, fontSize: 12),
              )
            else
              SizedBox(
                height: 36,
                child: ListView.separated(
                  scrollDirection: Axis.horizontal,
                  itemCount: _searchHits.length,
                  separatorBuilder: (_, _) => const SizedBox(width: 6),
                  itemBuilder: (_, idx) {
                    final hit = _searchHits[idx];
                    final active = hit.pageIndex == _currentPage;
                    return ActionChip(
                      label: Text(
                        'Page ${hit.pageIndex + 1} (${hit.matchCount})',
                        style: TextStyle(
                          fontSize: 12,
                          color: active ? p.onAccent : p.text,
                        ),
                      ),
                      backgroundColor: active ? p.accent : p.panel2,
                      tooltip: hit.snippet,
                      onPressed: () => _goToPage(hit.pageIndex),
                    );
                  },
                ),
              ),
          ],
        ],
      ),
    );
  }

  Widget _buildBody(PyxisPalette p) {
    if (_loading) {
      return Center(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            const CircularProgressIndicator(),
            const SizedBox(height: 12),
            Text(
              'Decrypting PDF in memory…',
              style: TextStyle(color: p.muted),
            ),
          ],
        ),
      );
    }

    final doc = _doc;
    if (doc != null && doc.passwordRequired) {
      return _buildPasswordPrompt(p);
    }

    if (_error != null && (doc == null || doc.docToken == null)) {
      return Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 420),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                PyxisIcon(
                  'file-pdf',
                  size: 40,
                  color: p.danger,
                ),
                const SizedBox(height: 12),
                Text(
                  _error!,
                  textAlign: TextAlign.center,
                  style: const TextStyle(fontSize: 15),
                ),
                const SizedBox(height: 16),
                OutlinedButton(
                  onPressed: () => Navigator.of(context).pop(),
                  child: const Text('Back to vault'),
                ),
              ],
            ),
          ),
        ),
      );
    }

    if (doc == null || doc.docToken == null || doc.pageCount == 0) {
      return const Center(child: Text('Unable to display PDF.'));
    }

    final dpr = MediaQuery.devicePixelRatioOf(context);

    return PageView.builder(
      controller: _pageCtrl,
      itemCount: doc.pageCount,
      physics: _zoomScale > 1.05 ? const NeverScrollableScrollPhysics() : null,
      onPageChanged: (idx) {
        widget.app.autoLock.recordActivity();
        _zoomCtrl.value = Matrix4.identity();
        setState(() {
          _currentPage = idx;
          _zoomScale = 1.0;
        });
      },
      itemBuilder: (context, idx) {
        final pageSize = idx < doc.pages.length
            ? doc.pages[idx]
            : const FfiPdfPageSize(widthPt: 612, heightPt: 792);
        return LayoutBuilder(
          builder: (context, constraints) {
            final maxW = math.max(240.0, constraints.maxWidth - 24);
            final targetPx = _bucketWidthPx(maxW, dpr);
            return InteractiveViewer(
              transformationController:
                  idx == _currentPage ? _zoomCtrl : null,
              minScale: 1.0,
              maxScale: 4.0,
              child: Center(
                child: Padding(
                  padding: const EdgeInsets.all(12),
                  child: _PdfPageCanvas(
                    key: ValueKey('${doc.docToken}:$idx:$targetPx'),
                    pageSize: pageSize,
                    quarterTurns: _quarterTurns,
                    invertColors: _invertColors,
                    loader: () => _loadPage(idx, targetPx),
                  ),
                ),
              ),
            );
          },
        );
      },
    );
  }

  Widget _buildPasswordPrompt(PyxisPalette p) {
    return Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 400),
          child: Container(
            padding: const EdgeInsets.all(20),
            decoration: BoxDecoration(
              color: p.panel,
              borderRadius: BorderRadius.circular(14),
              border: Border.all(color: p.line),
            ),
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    PyxisIcon('lock', size: 20, color: p.accent),
                    const SizedBox(width: 8),
                    const Expanded(
                      child: Text(
                        'Password-protected PDF',
                        style: TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 8),
                Text(
                  'Enter the PDF password to decrypt and view it in memory. '
                  'No temporary files are written to disk.',
                  style: TextStyle(fontSize: 13, color: p.muted),
                ),
                const SizedBox(height: 14),
                TextField(
                  controller: _passCtrl,
                  autofocus: true,
                  enabled: !_passwordSubmitting,
                  obscureText: _obscurePassword,
                  decoration: InputDecoration(
                    labelText: 'PDF password',
                    suffixIcon: IconButton(
                      icon: PyxisIcon(
                        _obscurePassword ? 'eye' : 'eye-off',
                        size: 18,
                      ),
                      tooltip: _obscurePassword
                          ? 'Show password'
                          : 'Hide password',
                      onPressed: () =>
                          setState(() => _obscurePassword = !_obscurePassword),
                    ),
                  ),
                  onSubmitted: (_) => _submitPassword(),
                ),
                if (_error != null) ...[
                  const SizedBox(height: 8),
                  Text(
                    _error!,
                    style: TextStyle(
                      color: p.danger,
                      fontSize: 13,
                    ),
                  ),
                ],
                const SizedBox(height: 14),
                Row(
                  mainAxisAlignment: MainAxisAlignment.end,
                  children: [
                    TextButton(
                      onPressed: _passwordSubmitting
                          ? null
                          : () {
                              _passCtrl.clear();
                              Navigator.of(context).pop();
                            },
                      child: const Text('Cancel'),
                    ),
                    const SizedBox(width: 8),
                    FilledButton(
                      onPressed: _passwordSubmitting ? null : _submitPassword,
                      child: Text(
                        _passwordSubmitting ? 'Opening…' : 'Unlock PDF',
                      ),
                    ),
                  ],
                ),
              ],
            ),
          ),
        ),
      ),
    );
  }

  void _submitPassword() {
    final pw = _passCtrl.text;
    if (pw.isEmpty) {
      setState(() => _error = 'Enter the PDF password.');
      return;
    }
    unawaited(_openDocument(password: pw));
  }

  Widget _buildBottomBar(PyxisPalette p, int pageCount) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
      decoration: BoxDecoration(
        color: p.panel,
        border: Border(top: BorderSide(color: p.line)),
      ),
      child: Row(
        children: [
          IconButton(
            icon: const PyxisIcon('chevron-left', size: 18),
            tooltip: 'Previous page',
            onPressed: _currentPage > 0
                ? () => _goToPage(_currentPage - 1)
                : null,
          ),
          Expanded(
            child: Slider(
              min: 0,
              max: (pageCount - 1).toDouble(),
              divisions: pageCount > 1 ? pageCount - 1 : 1,
              value: _currentPage.clamp(0, pageCount - 1).toDouble(),
              onChanged: (v) => _goToPage(v.round()),
            ),
          ),
          IconButton(
            icon: const PyxisIcon('chevron-right', size: 18),
            tooltip: 'Next page',
            onPressed: _currentPage + 1 < pageCount
                ? () => _goToPage(_currentPage + 1)
                : null,
          ),
        ],
      ),
    );
  }
}

class _PdfPageCanvas extends StatefulWidget {
  const _PdfPageCanvas({
    super.key,
    required this.pageSize,
    required this.quarterTurns,
    required this.invertColors,
    required this.loader,
  });

  final FfiPdfPageSize pageSize;
  final int quarterTurns;
  final bool invertColors;
  final Future<Uint8List?> Function() loader;

  @override
  State<_PdfPageCanvas> createState() => _PdfPageCanvasState();
}

class _PdfPageCanvasState extends State<_PdfPageCanvas> {
  Uint8List? _bytes;
  String? _error;
  bool _loading = true;

  @override
  void initState() {
    super.initState();
    unawaited(_load());
  }

  Future<void> _load() async {
    try {
      final bytes = await widget.loader();
      if (!mounted) return;
      setState(() {
        _bytes = bytes;
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = PyxisUiError.from(e).message;
        _loading = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final w = widget.pageSize.widthPt > 0 ? widget.pageSize.widthPt : 612.0;
    final h = widget.pageSize.heightPt > 0 ? widget.pageSize.heightPt : 792.0;
    final aspect = widget.quarterTurns.isOdd ? (h / w) : (w / h);

    Widget content;
    if (_loading) {
      content = Container(
        color: p.panel,
        alignment: Alignment.center,
        child: const CircularProgressIndicator(),
      );
    } else if (_error != null || _bytes == null) {
      content = Container(
        color: p.panel,
        padding: const EdgeInsets.all(16),
        alignment: Alignment.center,
        child: Text(
          _error ?? 'Could not render this page.',
          textAlign: TextAlign.center,
          style: TextStyle(color: p.danger, fontSize: 13),
        ),
      );
    } else {
      Widget img = Image.memory(
        _bytes!,
        fit: BoxFit.contain,
        gaplessPlayback: true,
        filterQuality: FilterQuality.medium,
      );
      if (widget.quarterTurns != 0) {
        img = RotatedBox(quarterTurns: widget.quarterTurns, child: img);
      }
      if (widget.invertColors) {
        img = ColorFiltered(
          colorFilter: _kDarkReadingInvertFilter,
          child: img,
        );
      }
      content = img;
    }

    return AspectRatio(
      aspectRatio: aspect.clamp(0.25, 4.0),
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: widget.invertColors ? p.panel : Colors.white,
          borderRadius: BorderRadius.circular(4),
          boxShadow: const [
            BoxShadow(
              color: Color(0x55000000),
              blurRadius: 12,
              offset: Offset(0, 4),
            ),
          ],
        ),
        child: ClipRRect(
          borderRadius: BorderRadius.circular(4),
          child: content,
        ),
      ),
    );
  }
}
