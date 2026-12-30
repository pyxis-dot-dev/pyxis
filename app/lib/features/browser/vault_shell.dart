import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/auth/idle_controller.dart';
import 'package:pyxis/features/auth/pyxis_os_recover_screen.dart';
import 'package:pyxis/features/auth/pyxis_os_screens.dart';
import 'package:pyxis/features/browser/archive_dialogs.dart';
import 'package:pyxis/features/browser/browser_controller.dart';
import 'package:pyxis/features/browser/browser_dialogs.dart';
import 'package:pyxis/features/browser/browser_sidebar.dart';
import 'package:pyxis/features/browser/command_palette.dart';
import 'package:pyxis/features/browser/conflict_copy_banner.dart';
import 'package:pyxis/features/browser/context_menu.dart';
import 'package:pyxis/features/browser/progress_panel.dart';
import 'package:pyxis/features/browser/vault_repaired_banner.dart';
import 'package:pyxis/features/browser/vault_replaced_banner.dart';
import 'package:pyxis/features/browser/vault_tree.dart';
import 'package:pyxis/features/player/audio_mini_player.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Countdown banner shown during the 30-second pre-lock warning window or
/// while a long-running hold defers an owed auto-lock.
class AutoLockWarningBanner extends StatelessWidget {
  const AutoLockWarningBanner({
    super.key,
    required this.autoLock,
    this.asOverlay = false,
  });

  final AutoLockController autoLock;
  final bool asOverlay;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: autoLock,
      builder: (_, _) {
        if (!autoLock.isWarning && !autoLock.lockOwed) {
          return const SizedBox.shrink();
        }
        final String message;
        if (autoLock.lockOwed) {
          message =
              'Inactivity timeout passed. The vault locks when '
              'the operation finishes.';
        } else if (autoLock.isHolding) {
          message =
              'Inactivity timeout in ${autoLock.countdownText}. The '
              'operation keeps going; the vault locks when it '
              'finishes.';
        } else {
          message =
              'Locking in ${autoLock.countdownText} due to inactivity.';
        }
        final bg = asOverlay
            ? Color.alphaBlend(p.warning.withValues(alpha: 0.22), p.panel)
            : p.warning.withValues(alpha: 0.16);
        final content = Material(
          key: const Key('auto-lock-warning-banner'),
          color: bg,
          elevation: asOverlay ? 4 : 0,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 8),
            child: Row(
              children: [
                Expanded(
                  child: Text(message, style: TextStyle(color: p.warning)),
                ),
                if (!autoLock.lockOwed)
                  TextButton(
                    onPressed: autoLock.recordActivity,
                    child: const Text('Stay unlocked'),
                  ),
              ],
            ),
          ),
        );
        if (!asOverlay) return content;
        return SafeArea(bottom: false, child: content);
      },
    );
  }
}

/// Main unlocked vault screen combining adaptive desktop/mobile navigation,
/// search/sort/view controls, import/share/progress banners, bulk file actions,
/// and the customizable grid/list content body.
class VaultShell extends StatefulWidget {
  const VaultShell({
    super.key,
    required this.app,
    required this.browser,
    this.onOpenImage,
    this.onOpenVideo,
    this.onOpenAudio,
    this.onOpenArchive,
    this.onOpenDisc,
    this.onOpenPdf,
    this.onOpenText,
    this.onStartSlideshow,
    this.onOpenSettings,
    this.onOpenAppearance,
    this.onOpenContainerTools,
    this.onOpenMerge,
    this.onRecoverOsVault,
    this.galleryBuilder,
    this.showAutoLockBanner = true,
  });

  final PyxisAppController app;
  final BrowserController browser;
  final void Function(FfiEntryInfo entry)? onOpenImage;
  final void Function(FfiEntryInfo entry)? onOpenVideo;
  final void Function(FfiEntryInfo entry)? onOpenAudio;
  final void Function(FfiEntryInfo entry)? onOpenArchive;
  final void Function(FfiEntryInfo entry)? onOpenDisc;
  final void Function(FfiEntryInfo entry)? onOpenPdf;
  final void Function(
    FfiEntryInfo entry, {
    String? initialContent,
    int? initialLine,
    String? initialSearchQuery,
  })? onOpenText;
  final VoidCallback? onStartSlideshow;
  final VoidCallback? onOpenSettings;
  final VoidCallback? onOpenAppearance;
  final VoidCallback? onOpenContainerTools;
  final VoidCallback? onOpenMerge;
  final VoidCallback? onRecoverOsVault;
  final Widget Function(BuildContext context, List<BrowserItem> items)? galleryBuilder;
  final bool showAutoLockBanner;

  @override
  State<VaultShell> createState() => _VaultShellState();
}

class _VaultShellState extends State<VaultShell> {
  final TextEditingController _searchCtrl = TextEditingController();
  final FocusNode _searchFocus = FocusNode();
  final FocusNode _rootFocus = FocusNode(debugLabel: 'VaultShell');
  final FocusNode _recoverFocus = FocusNode(debugLabel: 'Recover this vault');
  bool _recoverOffered = false;
  bool _pendingRootFocus = false;

  /// Decided once, when the shell first builds: Flutter re-runs a Focus's
  /// autofocus when the flag later turns on, and that would pull the focus
  /// back from a screen pushed on top (the F8 recover summary).
  late final bool _rootAutofocus = !_offersOsRecover;

  /// pyxisOS shows "Recover this vault…" on the degraded banner (F8).
  bool get _offersOsRecover {
    final app = widget.app;
    final info = app.vaultInfo;
    return isPyxisOs &&
        app.osVault != null &&
        (info?.readOnly ?? false) &&
        (info?.warning?.isNotEmpty ?? false);
  }
  final GlobalKey<ScaffoldState> _scaffoldKey = GlobalKey<ScaffoldState>();
  bool _backArmedToExit = false;
  Timer? _backExitTimer;
  StreamSubscription<List<String>>? _dropSub;

  @override
  void initState() {
    super.initState();
    widget.browser.addListener(_onBrowserChanged);
    _dropSub = widget.app.desktopDrops.listen(_onDesktopDropEvent);
  }

  @override
  void didUpdateWidget(covariant VaultShell oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.browser != widget.browser) {
      oldWidget.browser.removeListener(_onBrowserChanged);
      widget.browser.addListener(_onBrowserChanged);
    }
    if (oldWidget.app != widget.app) {
      unawaited(_dropSub?.cancel());
      _dropSub = widget.app.desktopDrops.listen(_onDesktopDropEvent);
    }
  }

  void _onBrowserChanged() {
    if (widget.browser.searchQuery.isEmpty && _searchCtrl.text.isNotEmpty) {
      _searchCtrl.clear();
    }
  }

  void _onDesktopDropEvent(List<String> _) {
    if (!mounted) return;
    if (ModalRoute.of(context)?.isCurrent != true) return;
    unawaited(_onDropImport());
  }

  @override
  void dispose() {
    widget.browser.removeListener(_onBrowserChanged);
    unawaited(_dropSub?.cancel());
    _backExitTimer?.cancel();
    _searchCtrl.dispose();
    _searchFocus.dispose();
    _rootFocus.dispose();
    _recoverFocus.dispose();
    super.dispose();
  }

  void _armBackToExit() {
    _backExitTimer?.cancel();
    unawaited(HapticFeedback.selectionClick());
    setState(() => _backArmedToExit = true);
    ScaffoldMessenger.of(context)
      ..hideCurrentSnackBar()
      ..showSnackBar(
        const SnackBar(
          content: Text('Press back again to exit'),
          duration: Duration(seconds: 2),
        ),
      );
    _backExitTimer = Timer(const Duration(seconds: 2), () {
      if (mounted && _backArmedToExit) {
        setState(() => _backArmedToExit = false);
      }
    });
  }

  void _disarmBackToExit() {
    if (_backArmedToExit) {
      _backExitTimer?.cancel();
      setState(() => _backArmedToExit = false);
    }
  }

  Future<void> _onNewTextNote() async {
    final created = await showNewTextNoteDialog(context, widget.browser);
    if (created != null && mounted) {
      widget.onOpenText?.call(created, initialContent: '');
    }
  }

  void _openEntry(FfiEntryInfo entry) {
    if (entry.kind == 'image') {
      widget.onOpenImage?.call(entry);
    } else if (entry.kind == 'video') {
      widget.onOpenVideo?.call(entry);
    } else if (entry.kind == 'audio') {
      if (widget.onOpenAudio != null) {
        widget.onOpenAudio!(entry);
      } else {
        unawaited(widget.app.audio.playQueue([entry]));
      }
    } else if (entry.kind == 'archive') {
      if (widget.onOpenArchive != null) {
        widget.onOpenArchive!(entry);
      } else {
        unawaited(showExtractDialog(context, widget.browser, entry));
      }
    } else if (entry.kind == 'disc' && widget.onOpenDisc != null) {
      widget.onOpenDisc!(entry);
    } else if (entry.kind == 'pdf' && widget.onOpenPdf != null) {
      widget.onOpenPdf!(entry);
    } else if (entry.kind == 'text' && widget.onOpenText != null) {
      widget.onOpenText!(entry);
    }
  }

  void _openCommandPalette({String initialQuery = ''}) {
    final items = buildCommandPaletteItems(
      app: widget.app,
      browser: widget.browser,
      onOpenEntry: _openEntry,
      onNewTextNote: () => unawaited(_onNewTextNote()),
      onNewFolder: () => unawaited(showNewFolderDialog(context, widget.browser)),
      onAddFiles: () => unawaited(_onAddFiles()),
      onStartSlideshow: widget.onStartSlideshow,
      onOpenSettings: widget.onOpenSettings,
      onOpenAppearance: widget.onOpenAppearance,
      onOpenContainerTools: widget.onOpenContainerTools,
      onOpenMerge: widget.onOpenMerge,
      onSetOsPhrase: widget.app.osExposedUuid == null
          ? null
          : () => unawaited(showSavePhraseDialog(context, widget.app)),
    );
    unawaited(
      showCommandPalette(
        context,
        items: items,
        initialQuery: initialQuery,
        searchNotes: (query) =>
            widget.app.backend.searchTextFiles(query: query),
        onOpenNoteHit: (hit, query) {
          final entries = widget.browser.entryList.entries;
          final idx = entries.indexWhere((e) => e.id == hit.entryId);
          if (idx < 0) return;
          final entry = entries[idx];
          final parent = parentFolderOf(entry.name);
          if (parent != widget.browser.currentFolder) {
            widget.browser.navigateTo(parent);
          }
          widget.onOpenText?.call(
            entry,
            initialLine: hit.lineNumber,
            initialSearchQuery: query,
          );
        },
      ),
    );
  }

  /// Handles desktop browser shortcuts without swallowing text-editing keys
  /// (such as Android soft-keyboard Backspace, Delete, Ctrl+A, or Ctrl+Z)
  /// while a `TextField` / `EditableText` has focus.
  KeyEventResult _onBrowserKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;

    final browser = widget.browser;
    final readOnly = widget.app.vaultInfo?.readOnly ?? false;
    final features = widget.app.vaultInfo?.features;
    final key = event.logicalKey;
    final hw = HardwareKeyboard.instance;
    final primaryMod = hw.isControlPressed || hw.isMetaPressed;
    final shift = hw.isShiftPressed;
    final alt = hw.isAltPressed;

    if (primaryMod && !alt && !shift && key == LogicalKeyboardKey.keyK) {
      _openCommandPalette();
      return KeyEventResult.handled;
    }
    if (primaryMod && !alt && !shift && key == LogicalKeyboardKey.keyN) {
      if (!readOnly && (features?.import_ ?? true)) {
        unawaited(_onNewTextNote());
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    }
    if (primaryMod && !alt && shift && key == LogicalKeyboardKey.keyN) {
      if (!readOnly && (features?.folders ?? true)) {
        unawaited(showNewFolderDialog(context, browser));
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    }
    if (!primaryMod && !alt && !shift && key == LogicalKeyboardKey.escape) {
      if (browser.hasSelection) {
        browser.clearSelection();
        return KeyEventResult.handled;
      }
      if (browser.searchQuery.isNotEmpty) {
        _searchCtrl.clear();
        browser.setSearch('');
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    }

    // Never intercept typing/editing keys (especially Backspace on Android
    // keyboards) while any text input has focus.
    final focusedCtx = FocusManager.instance.primaryFocus?.context;
    final inTextField = _searchFocus.hasFocus ||
        focusedCtx?.widget is EditableText ||
        focusedCtx?.findAncestorWidgetOfExactType<EditableText>() != null;
    if (inTextField) return KeyEventResult.ignored;

    if (primaryMod && !alt && !shift && key == LogicalKeyboardKey.keyA) {
      browser.selectAllVisible();
      return KeyEventResult.handled;
    }
    if (primaryMod && !alt && !shift && key == LogicalKeyboardKey.keyZ) {
      if (browser.lastUndo != null) {
        unawaited(browser.undoLast());
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    }
    if (!primaryMod && !alt && !shift && key == LogicalKeyboardKey.f2) {
      if (!readOnly && browser.selectionCount == 1) {
        final sel = browser.selectedItems;
        if (sel.length == 1) {
          unawaited(showRenameDialog(context, browser, sel.first));
          return KeyEventResult.handled;
        }
      }
      return KeyEventResult.ignored;
    }
    if (!primaryMod && !alt && key == LogicalKeyboardKey.delete) {
      if (!readOnly && browser.hasSelection) {
        unawaited(deleteSelection(context, browser, forGood: shift));
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    }
    if (!primaryMod && !alt && !shift && key == LogicalKeyboardKey.backspace) {
      if (browser.currentFolder.isNotEmpty) {
        browser.goUp();
        return KeyEventResult.handled;
      }
      return KeyEventResult.ignored;
    }
    return KeyEventResult.ignored;
  }

  Future<void> _onAddFiles() async {
    final res = await widget.browser.startAddFiles();
    if (!mounted) return;
    await handlePendingImportResult(context, widget.browser, res);
  }

  Future<void> _onAddFolder() async {
    final res = await widget.browser.startAddFolder();
    if (!mounted) return;
    await handlePendingImportResult(context, widget.browser, res);
  }

  Future<void> _onDropImport() async {
    final res = await widget.browser.importDropped();
    if (!mounted) return;
    await handlePendingImportResult(context, widget.browser, res);
  }

  Future<void> _onImportShared() async {
    final res = await widget.browser.startImportShared();
    if (!mounted) return;
    await handlePendingImportResult(context, widget.browser, res);
  }

  void _onActivateItem(BrowserItem item) {
    if (item.isFolder) {
      widget.browser.navigateTo(item.path);
      return;
    }
    final entry = item.entry!;
    if (entry.kind == 'image') {
      widget.onOpenImage?.call(entry);
    } else if (entry.kind == 'video') {
      widget.onOpenVideo?.call(entry);
    } else if (entry.kind == 'audio') {
      if (widget.onOpenAudio != null) {
        widget.onOpenAudio!(entry);
      } else {
        unawaited(widget.app.audio.playQueue([entry]));
      }
    } else if (entry.kind == 'archive') {
      if (widget.onOpenArchive != null) {
        widget.onOpenArchive!(entry);
      } else {
        unawaited(showExtractDialog(context, widget.browser, entry));
      }
    } else if (entry.kind == 'disc' && widget.onOpenDisc != null) {
      widget.onOpenDisc!(entry);
    } else if (entry.kind == 'pdf' && widget.onOpenPdf != null) {
      widget.onOpenPdf!(entry);
    } else if (entry.kind == 'text' && widget.onOpenText != null) {
      widget.onOpenText!(entry);
    } else {
      widget.browser.toggleSelect(item.selectionKey);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final app = widget.app;
    final browser = widget.browser;
    final isMobile = PyxisBreakpoints.isMobile(context);
    final items = browser.visibleItems;
    final features = app.vaultInfo?.features;
    final readOnly = app.vaultInfo?.readOnly ?? false;
    final isRemote = app.vaultInfo?.remote ?? false;
    final isDegraded =
        readOnly && (app.vaultInfo?.warning?.isNotEmpty ?? false);
    final isCurrentRoute = ModalRoute.of(context)?.isCurrent ?? true;
    final offersRecover = _offersOsRecover;
    if (offersRecover != _recoverOffered) {
      _recoverOffered = offersRecover;
      // The button takes the focus when it appears, even if the shell (and
      // its root focus) was already showing another vault. Only while this
      // screen is on top: never pull the focus from a screen above it.
      if (offersRecover) {
        _pendingRootFocus = false;
        WidgetsBinding.instance.addPostFrameCallback((_) {
          if (mounted &&
              (ModalRoute.of(context)?.isCurrent ?? true) &&
              _offersOsRecover) {
            _recoverFocus.requestFocus();
          }
        });
      } else {
        _pendingRootFocus = true;
      }
    }
    if (_pendingRootFocus && isCurrentRoute && !offersRecover) {
      _pendingRootFocus = false;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted &&
            (ModalRoute.of(context)?.isCurrent ?? true) &&
            !_rootFocus.hasFocus &&
            !_offersOsRecover) {
          _rootFocus.requestFocus();
        }
      });
    }
    final crumbs = breadcrumbsOf(browser.currentFolder);
    final rawVaultPath = app.pendingFolder?.path ?? 'Vault';
    final vaultTitle = isMobile
        ? rawVaultPath
              .split(RegExp(r'[/\\]'))
              .where((s) => s.isNotEmpty)
              .lastOrNull ??
            'Vault'
        : rawVaultPath;
    final canExitVault =
        _backArmedToExit &&
        !browser.hasSelection &&
        browser.currentFolder.isEmpty;

    return PopScope<void>(
      canPop: canExitVault,
      onPopInvokedWithResult: (didPop, _) {
        if (didPop) return;
        if (_scaffoldKey.currentState?.isDrawerOpen ?? false) {
          _disarmBackToExit();
          Navigator.of(context).pop();
          return;
        }
        if (browser.hasSelection) {
          _disarmBackToExit();
          browser.clearSelection();
          return;
        }
        if (browser.currentFolder.isNotEmpty) {
          _disarmBackToExit();
          browser.goUp();
          return;
        }
        // At vault root: require a second quick back press within 2s to exit.
        _armBackToExit();
      },
      child: Focus(
        // Takes the focus when the vault opens and nothing else has it, so
        // the shortcuts (Ctrl+K) work from the keyboard alone (pyxisOS
        // kiosk); Tab still moves straight to the first control. Not when
        // the degraded banner offers "Recover this vault…": that button
        // takes the focus instead (F8), and Ctrl+K still works from it.
        focusNode: _rootFocus,
        autofocus: _rootAutofocus,
        skipTraversal: true,
        onKeyEvent: _onBrowserKeyEvent,
        child: Listener(
          behavior: HitTestBehavior.translucent,
          onPointerDown: (_) => app.autoLock.recordActivity(),
          child: Scaffold(
        key: _scaffoldKey,
        drawer: isMobile
            ? Drawer(
                backgroundColor: p.panel,
                child: SafeArea(
                  child: BrowserSidebar(
                    browser: browser,
                    onNavigateDone: () => Navigator.of(context).pop(),
                  ),
                ),
              )
            : null,
        appBar: AppBar(
          leading: IconButton(
            icon: const PyxisIcon('panel-left', size: 20),
            tooltip: isMobile ? 'Folders & tags' : 'Toggle sidebar',
            onPressed: () {
              if (isMobile) {
                _scaffoldKey.currentState?.openDrawer();
              } else {
                browser.toggleSidebar();
              }
            },
          ),
          titleSpacing: 4,
          title: Row(
            children: [
              const PyxisLogo(size: 24),
              const SizedBox(width: 8),
              Flexible(
                child: Text(
                  vaultTitle,
                  overflow: TextOverflow.ellipsis,
                  style: const TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
                ),
              ),
              // On a phone, the vault's name needs the room: the vault's
              // details say why one on a server can't be changed.
              if (readOnly && !(isRemote && isMobile)) ...[
                const SizedBox(width: 8),
                Container(
                  padding: const EdgeInsets.symmetric(horizontal: 7, vertical: 2),
                  decoration: BoxDecoration(
                    color: p.warning.withValues(alpha: 0.16),
                    borderRadius: BorderRadius.circular(6),
                    border: Border.all(
                      color: p.warning.withValues(alpha: 0.5),
                    ),
                  ),
                  child: Text(
                    isRemote ? 'View only' : 'Read-only',
                    style: TextStyle(fontSize: 11, color: p.warning),
                  ),
                ),
              ],
            ],
          ),
          actions: [
            if (!isMobile)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 10, horizontal: 4),
                child: OutlinedButton.icon(
                  onPressed: _openCommandPalette,
                  style: OutlinedButton.styleFrom(
                    padding: const EdgeInsets.symmetric(horizontal: 10),
                    minimumSize: const Size(0, 34),
                  ),
                  icon: PyxisIcon('search', size: 14, color: p.muted),
                  label: Text(
                    'Jump  Ctrl+K',
                    style: TextStyle(fontSize: 12, color: p.muted),
                  ),
                ),
              ),
            if (isRemote)
              IconButton(
                key: const Key('look-for-changes'),
                icon: const PyxisIcon('refresh-cw', size: 19),
                tooltip: 'Look for changes from other devices',
                onPressed: app.busy
                    ? null
                    : () => unawaited(app.refreshRemote()),
              ),
            if (!readOnly && (features?.import_ ?? true))
              PopupMenuButton<String>(
                tooltip: 'Add to vault',
                icon: const PyxisIcon('plus', size: 20),
                onSelected: (v) {
                  if (v == 'files') unawaited(_onAddFiles());
                  if (v == 'folder') unawaited(_onAddFolder());
                  if (v == 'note') {
                    unawaited(() async {
                      final created = await showNewTextNoteDialog(context, browser);
                      if (created != null && mounted) {
                        widget.onOpenText?.call(created, initialContent: '');
                      }
                    }());
                  }
                  if (v == 'mkdir') unawaited(showNewFolderDialog(context, browser));
                },
                itemBuilder: (_) => [
                  const PopupMenuItem(value: 'files', child: Text('Add files…')),
                  if (app.platformInfo.addFolder)
                    const PopupMenuItem(value: 'folder', child: Text('Add folder…')),
                  const PopupMenuItem(value: 'note', child: Text('New text note…')),
                  if (features?.folders ?? true)
                    const PopupMenuItem(value: 'mkdir', child: Text('New folder…')),
                ],
              ),
            if (widget.onStartSlideshow != null)
              IconButton(
                icon: const PyxisIcon('play', size: 19),
                tooltip: 'Start slideshow',
                onPressed: widget.onStartSlideshow,
              ),
            if (widget.onOpenContainerTools != null)
              IconButton(
                icon: const PyxisIcon('info', size: 19),
                tooltip: 'Vault info & maintenance',
                onPressed: widget.onOpenContainerTools,
              ),
            if (widget.onOpenSettings != null)
              IconButton(
                icon: const PyxisIcon('settings', size: 19),
                tooltip: 'Settings',
                onPressed: widget.onOpenSettings,
              ),
            IconButton(
              icon: PyxisIcon('lock', size: 19, color: p.accent),
              tooltip: 'Lock vault',
              onPressed: () => unawaited(app.lockVault()),
            ),
          ],
        ),
        body: Stack(
          children: [
            Column(
              children: [
                // Auto-lock countdown warning (disabled here when hosted by
                // PyxisApp, which renders the global top overlay banner).
                if (widget.showAutoLockBanner)
                  AutoLockWarningBanner(autoLock: app.autoLock),
                // Degraded vault warning banner (F8)
                if (isDegraded)
                  Container(
                    key: const Key('degraded-vault-banner'),
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 10,
                    ),
                    decoration: BoxDecoration(
                      color: p.warning.withValues(alpha: 0.14),
                      border: Border(
                        bottom: BorderSide(
                          color: p.warning.withValues(alpha: 0.45),
                        ),
                      ),
                    ),
                    child: Row(
                      children: [
                        PyxisIcon('info', size: 18, color: p.warning),
                        const SizedBox(width: 10),
                        Expanded(
                          child: Text(
                            'This vault stopped in the middle of saving and is read-only. Your files are safe to read.',
                            style: TextStyle(color: p.text, fontSize: 13),
                          ),
                        ),
                        if (isPyxisOs && app.osVault != null) ...[
                          const SizedBox(width: 12),
                          OutlinedButton(
                            key: const Key('degraded-recover-button'),
                            focusNode: _recoverFocus,
                            autofocus: true,
                            onPressed: app.busy
                                ? null
                                : () {
                                    final vault = app.osVault;
                                    if (vault == null) return;
                                    if (widget.onRecoverOsVault != null) {
                                      widget.onRecoverOsVault!();
                                    } else {
                                      unawaited(
                                        openPyxisOsRecoverScreen(
                                          context,
                                          controller: app,
                                          source: vault,
                                        ).then((_) {
                                          // The recovered vault has no
                                          // banner button to return to.
                                          if (!mounted || !context.mounted) {
                                            return;
                                          }
                                          if ((ModalRoute.of(context)?.isCurrent ??
                                                  true) &&
                                              !_offersOsRecover) {
                                            _rootFocus.requestFocus();
                                          }
                                        }),
                                      );
                                    }
                                  },
                            child: const Text('Recover this vault…'),
                          ),
                        ] else if (!isPyxisOs &&
                            widget.onOpenContainerTools != null) ...[
                          const SizedBox(width: 12),
                          OutlinedButton(
                            key: const Key('degraded-check-recover-button'),
                            onPressed: app.busy
                                ? null
                                : widget.onOpenContainerTools,
                            child: const Text('Check & recover…'),
                          ),
                        ],
                      ],
                    ),
                  ),
                if (app.repairedPages > 0 || app.lostPages > 0)
                  VaultRepairedBanner(app: app),
                if (app.vaultReplaced)
                  VaultReplacedBanner(app: app)
                else if (widget.onOpenMerge != null && (!readOnly || isRemote))
                  ConflictCopyBanner(
                    key: ValueKey(app.remoteLooks),
                    app: app,
                    onMerge: widget.onOpenMerge!,
                  ),
                // Progress bar
                if (app.progress != null)
                  ProgressPanel(
                    progress: app.progress!,
                    onCancel: app.cancelOperation,
                  ),
                // Android shared inbox waiting banner
                if (app.sharedWaitingCount > 0)
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 8,
                    ),
                    color: p.accent.withValues(alpha: 0.14),
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(
                            '${plural(app.sharedWaitingCount, 'shared file')} ready to encrypt into this folder.',
                          ),
                        ),
                        FilledButton(
                          onPressed: _onImportShared,
                          child: const Text('Import here'),
                        ),
                        const SizedBox(width: 8),
                        TextButton(
                          onPressed: app.discardSharedFiles,
                          child: const Text('Discard'),
                        ),
                      ],
                    ),
                  ),
                // Error or toast banner
                if (app.error != null)
                  Padding(
                    padding: const EdgeInsets.fromLTRB(14, 8, 14, 0),
                    child: PyxisErrorBanner(
                      error: app.error!,
                      onDismiss: app.clearError,
                    ),
                  ),
                if (browser.toast != null)
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 6,
                    ),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      border: Border(bottom: BorderSide(color: p.line)),
                    ),
                    child: Row(
                      children: [
                        Expanded(
                          child: Text(
                            browser.toast!,
                            style: const TextStyle(fontSize: 13),
                          ),
                        ),
                        if (browser.toastUndoable && browser.lastUndo != null)
                          TextButton(
                            onPressed: browser.undoLast,
                            child: const Text('Undo'),
                          ),
                        IconButton(
                          icon: const PyxisIcon('x', size: 15),
                          visualDensity: VisualDensity.compact,
                          onPressed: () => browser.setToast(null),
                        ),
                      ],
                    ),
                  ),
                // Sub-toolbar: adaptive mobile single-row bar vs. spacious desktop bar
                if (isMobile)
                  Container(
                    padding: const EdgeInsets.fromLTRB(12, 8, 12, 8),
                    decoration: BoxDecoration(
                      border: Border(
                        bottom: BorderSide(color: p.line),
                      ),
                    ),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Row(
                          children: [
                            Expanded(
                              child: SizedBox(
                                height: 40,
                                child: TextField(
                                  enableIMEPersonalizedLearning: false,
                                  controller: _searchCtrl,
                                  focusNode: _searchFocus,
                                  textAlignVertical: TextAlignVertical.center,
                                  style: const TextStyle(fontSize: 14),
                                  decoration: InputDecoration(
                                    isDense: true,
                                    contentPadding: const EdgeInsets.symmetric(
                                      horizontal: 10,
                                      vertical: 8,
                                    ),
                                    hintText: browser.searchWholeVault
                                        ? 'Search vault…'
                                        : 'Search folder…',
                                    prefixIcon: Padding(
                                      padding: const EdgeInsets.all(10),
                                      child: PyxisIcon(
                                        'search',
                                        size: 15,
                                        color: p.muted,
                                      ),
                                    ),
                                    prefixIconConstraints: const BoxConstraints(
                                      minWidth: 36,
                                      minHeight: 36,
                                    ),
                                    suffixIcon: browser.searchQuery.isNotEmpty
                                        ? IconButton(
                                            icon: const PyxisIcon('x', size: 14),
                                            visualDensity:
                                                VisualDensity.compact,
                                            onPressed: () {
                                              _searchCtrl.clear();
                                              browser.setSearch('');
                                            },
                                          )
                                        : null,
                                  ),
                                  onChanged: browser.setSearch,
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            Tooltip(
                              message: browser.searchWholeVault
                                  ? 'Searching all vault — tap for this folder only'
                                  : 'Searching this folder — tap for all vault',
                              child: InkWell(
                                key: const Key('search-scope-toggle'),
                                borderRadius: BorderRadius.circular(8),
                                onTap: browser.toggleSearchScope,
                                child: Container(
                                  height: 40,
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 8,
                                  ),
                                  decoration: BoxDecoration(
                                    color: browser.searchWholeVault
                                        ? p.accent.withValues(alpha: 0.14)
                                        : p.panel,
                                    borderRadius: BorderRadius.circular(8),
                                    border: Border.all(
                                      color: browser.searchWholeVault
                                          ? p.accent.withValues(alpha: 0.5)
                                          : p.line,
                                    ),
                                  ),
                                  alignment: Alignment.center,
                                  child: Text(
                                    browser.searchWholeVault
                                        ? 'All vault'
                                        : 'This folder',
                                    style: TextStyle(
                                      fontSize: 11.5,
                                      fontWeight: FontWeight.w600,
                                      color: browser.searchWholeVault
                                          ? p.accent
                                          : p.text,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            Tooltip(
                              message:
                                  'Search inside notes, tags & commands',
                              child: Semantics(
                                button: true,
                                label:
                                    'Search inside notes, tags and commands',
                                child: InkWell(
                                  borderRadius: BorderRadius.circular(8),
                                  onTap: () => _openCommandPalette(
                                    initialQuery: _searchCtrl.text,
                                  ),
                                  child: Container(
                                    width: 40,
                                    height: 40,
                                    decoration: BoxDecoration(
                                      color: p.panel,
                                      borderRadius: BorderRadius.circular(8),
                                      border: Border.all(color: p.line),
                                    ),
                                    alignment: Alignment.center,
                                    child: PyxisIcon(
                                      'file-text',
                                      size: 16,
                                      color: p.accent,
                                    ),
                                  ),
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            PopupMenuButton<SortKey>(
                              tooltip:
                                  'Sort (${browser.sortKey.name} ${browser.sortDir == SortDir.asc ? '↑' : '↓'})',
                              onSelected: browser.setSort,
                              itemBuilder: (_) => [
                                for (final key in SortKey.values)
                                  PopupMenuItem(
                                    value: key,
                                    child: Row(
                                      children: [
                                        Expanded(
                                          child: Text('Sort by ${key.label}'),
                                        ),
                                        if (browser.sortKey == key)
                                          Text(
                                            browser.sortDir == SortDir.asc
                                                ? '↑'
                                                : '↓',
                                            style: TextStyle(
                                              color: p.accent,
                                              fontWeight: FontWeight.w700,
                                            ),
                                          ),
                                      ],
                                    ),
                                  ),
                              ],
                              child: Container(
                                width: 40,
                                height: 40,
                                decoration: BoxDecoration(
                                  color: p.panel,
                                  borderRadius: BorderRadius.circular(8),
                                  border: Border.all(color: p.line),
                                ),
                                alignment: Alignment.center,
                                child: const PyxisIcon(
                                  'arrow-up-down',
                                  size: 16,
                                ),
                              ),
                            ),
                            const SizedBox(width: 6),
                            Tooltip(
                              message: switch (browser.viewMode) {
                                ViewMode.grid => 'Switch to list view',
                                ViewMode.list => 'Switch to timeline',
                                ViewMode.timeline => 'Switch to grid view',
                              },
                              child: InkWell(
                                borderRadius: BorderRadius.circular(8),
                                onTap: () => browser.setViewMode(
                                  switch (browser.viewMode) {
                                    ViewMode.grid => ViewMode.list,
                                    ViewMode.list => ViewMode.timeline,
                                    ViewMode.timeline => ViewMode.grid,
                                  },
                                ),
                                child: Container(
                                  width: 40,
                                  height: 40,
                                  decoration: BoxDecoration(
                                    color: p.panel,
                                    borderRadius: BorderRadius.circular(8),
                                    border: Border.all(color: p.line),
                                  ),
                                  alignment: Alignment.center,
                                  child: PyxisIcon(
                                    switch (browser.viewMode) {
                                      ViewMode.grid => 'list',
                                      ViewMode.list => 'calendar',
                                      ViewMode.timeline => 'layout-grid',
                                    },
                                    size: 16,
                                  ),
                                ),
                              ),
                            ),
                          ],
                        ),
                        if (crumbs.length > 1) ...[
                          const SizedBox(height: 6),
                          SizedBox(
                            height: 32,
                            child: Row(
                              children: [
                                IconButton(
                                  icon: const PyxisIcon('arrow-left', size: 16),
                                  tooltip: 'Up one folder',
                                  visualDensity: VisualDensity.compact,
                                  padding: EdgeInsets.zero,
                                  constraints: const BoxConstraints(
                                    minWidth: 32,
                                    minHeight: 32,
                                  ),
                                  onPressed: browser.goUp,
                                ),
                                const SizedBox(width: 2),
                                Expanded(
                                  child: SingleChildScrollView(
                                    scrollDirection: Axis.horizontal,
                                    child: Row(
                                      mainAxisSize: MainAxisSize.min,
                                      children: [
                                        for (var i = 0; i < crumbs.length; i++) ...[
                                          if (i > 0)
                                            Padding(
                                              padding: const EdgeInsets.symmetric(
                                                horizontal: 2,
                                              ),
                                              child: PyxisIcon(
                                                'chevron-right',
                                                size: 13,
                                                color: p.muted,
                                              ),
                                            ),
                                          TextButton(
                                            style: TextButton.styleFrom(
                                              padding:
                                                  const EdgeInsets.symmetric(
                                                    horizontal: 6,
                                                  ),
                                              minimumSize: const Size(0, 30),
                                              tapTargetSize:
                                                  MaterialTapTargetSize
                                                      .shrinkWrap,
                                            ),
                                            onPressed: () => browser.navigateTo(
                                              crumbs[i].path,
                                            ),
                                            child: Text(
                                              crumbs[i].label,
                                              style: TextStyle(
                                                fontSize: 13,
                                                color: i == crumbs.length - 1
                                                    ? p.text
                                                    : p.muted,
                                                fontWeight:
                                                    i == crumbs.length - 1
                                                        ? FontWeight.w600
                                                        : FontWeight.w400,
                                              ),
                                            ),
                                          ),
                                        ],
                                      ],
                                    ),
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ],
                      ],
                    ),
                  )
                else
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                    decoration: BoxDecoration(
                      border: Border(
                        bottom: BorderSide(color: p.line),
                      ),
                    ),
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        // Breadcrumbs
                        Row(
                          mainAxisSize: MainAxisSize.min,
                          children: [
                            for (var i = 0; i < crumbs.length; i++) ...[
                              if (i > 0)
                                Padding(
                                  padding: const EdgeInsets.symmetric(horizontal: 2),
                                  child: PyxisIcon(
                                    'chevron-right',
                                    size: 14,
                                    color: p.muted,
                                  ),
                                ),
                              TextButton(
                                style: TextButton.styleFrom(
                                  padding: const EdgeInsets.symmetric(
                                    horizontal: 6,
                                  ),
                                  minimumSize: const Size(0, 32),
                                ),
                                onPressed: () =>
                                    browser.navigateTo(crumbs[i].path),
                                child: Text(
                                  crumbs[i].label,
                                  style: TextStyle(
                                    color: i == crumbs.length - 1
                                        ? p.text
                                        : p.muted,
                                    fontWeight: i == crumbs.length - 1
                                        ? FontWeight.w600
                                        : FontWeight.w400,
                                  ),
                                ),
                              ),
                            ],
                          ],
                        ),
                        // Search field
                        SizedBox(
                          width: 240,
                          child: TextField(
                            enableIMEPersonalizedLearning: false,
                            controller: _searchCtrl,
                            focusNode: _searchFocus,
                            decoration: InputDecoration(
                              isDense: true,
                              hintText: browser.searchWholeVault
                                  ? 'Search vault…'
                                  : 'Search folder…',
                              prefixIcon: Padding(
                                padding: const EdgeInsets.all(10),
                                child: PyxisIcon(
                                  'search',
                                  size: 15,
                                  color: p.muted,
                                ),
                              ),
                              suffixIcon: browser.searchQuery.isNotEmpty
                                  ? IconButton(
                                      icon: const PyxisIcon('x', size: 14),
                                      onPressed: () {
                                        _searchCtrl.clear();
                                        browser.setSearch('');
                                      },
                                    )
                                  : null,
                            ),
                            onChanged: browser.setSearch,
                          ),
                        ),
                        // Search scope toggle (All vault / This folder)
                        Tooltip(
                          message: browser.searchWholeVault
                              ? 'Searching all vault — click for this folder only'
                              : 'Searching this folder — click for all vault',
                          child: ChoiceChip(
                            key: const Key('search-scope-toggle'),
                            label: Text(
                              browser.searchWholeVault
                                  ? 'All vault'
                                  : 'This folder',
                              style: const TextStyle(fontSize: 12),
                            ),
                            selected: browser.searchWholeVault,
                            onSelected: (_) => browser.toggleSearchScope(),
                            visualDensity: VisualDensity.compact,
                          ),
                        ),
                        // Sort menu
                        PopupMenuButton<SortKey>(
                          tooltip: 'Sort',
                          onSelected: browser.setSort,
                          itemBuilder: (_) => [
                            for (final key in SortKey.values)
                              PopupMenuItem(
                                value: key,
                                child: Text('Sort by ${key.label}'),
                              ),
                          ],
                          child: Container(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 10,
                              vertical: 7,
                            ),
                            decoration: BoxDecoration(
                              color: p.panel,
                              borderRadius: BorderRadius.circular(8),
                              border: Border.all(color: p.line),
                            ),
                            child: Row(
                              mainAxisSize: MainAxisSize.min,
                              children: [
                                const PyxisIcon('arrow-up-down', size: 14),
                                const SizedBox(width: 6),
                                Text(
                                  '${browser.sortKey.name} ${browser.sortDir == SortDir.asc ? '↑' : '↓'}',
                                  style: const TextStyle(fontSize: 13),
                                ),
                              ],
                            ),
                          ),
                        ),
                        // Grid / List toggle
                        SegmentedButton<ViewMode>(
                          showSelectedIcon: false,
                          segments: const [
                            ButtonSegment(
                              value: ViewMode.grid,
                              icon: PyxisIcon('layout-grid', size: 15),
                              tooltip: 'Grid view',
                            ),
                            ButtonSegment(
                              value: ViewMode.list,
                              icon: PyxisIcon('list', size: 15),
                              tooltip: 'List view',
                            ),
                            ButtonSegment(
                              value: ViewMode.timeline,
                              icon: PyxisIcon('calendar', size: 15),
                              tooltip: 'Timeline of photos and videos',
                            ),
                          ],
                          selected: {browser.viewMode},
                          onSelectionChanged: (s) =>
                              browser.setViewMode(s.first),
                        ),
                      ],
                    ),
                  ),
                // Active filter summary banner
                if (browser.searchQuery.isNotEmpty ||
                    browser.activeTags.isNotEmpty)
                  _ActiveFilterBanner(
                    browser: browser,
                    onClear: () {
                      _searchCtrl.clear();
                      browser.clearFilters();
                    },
                  ),
                // Selection action bar
                if (browser.hasSelection)
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 6,
                    ),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      border: Border(bottom: BorderSide(color: p.line)),
                    ),
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 6,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        Text(
                          '${browser.selectionCount} selected',
                          style: const TextStyle(fontWeight: FontWeight.w600),
                        ),
                        TextButton(
                          onPressed: browser.selectAllVisible,
                          child: const Text('Select all'),
                        ),
                        if (!readOnly && browser.selectionCount == 1 && (features?.rename ?? true))
                          OutlinedButton.icon(
                            icon: const PyxisIcon('pencil', size: 14),
                            label: const Text('Rename'),
                            onPressed: () {
                              final selected = browser.selectedItems;
                              if (selected.length == 1) {
                                unawaited(
                                  showRenameDialog(context, browser, selected.first),
                                );
                              }
                            },
                          ),
                        if (!readOnly && (features?.moveCopy ?? true)) ...[
                          OutlinedButton.icon(
                            icon: const PyxisIcon('folder-input', size: 14),
                            label: const Text('Move'),
                            onPressed: () => unawaited(
                              showMoveOrCopyDialog(
                                context,
                                browser,
                                op: FfiOpKind.move,
                              ),
                            ),
                          ),
                          OutlinedButton.icon(
                            icon: const PyxisIcon('copy', size: 14),
                            label: const Text('Copy'),
                            onPressed: () => unawaited(
                              showMoveOrCopyDialog(
                                context,
                                browser,
                                op: FfiOpKind.copy,
                              ),
                            ),
                          ),
                        ],
                        if (!readOnly && (features?.tags ?? true))
                          OutlinedButton.icon(
                            icon: const PyxisIcon('tag', size: 14),
                            label: const Text('Tag'),
                            onPressed: () => unawaited(
                              showAddTagDialog(context, browser),
                            ),
                          ),
                        if (!readOnly && browser.selectionCount >= 1)
                          OutlinedButton.icon(
                            icon: const PyxisIcon('archive', size: 14),
                            label: const Text('Compress'),
                            onPressed: () => unawaited(
                              showCompressDialog(context, browser),
                            ),
                          ),
                        if (!readOnly &&
                            browser.selectionCount == 1 &&
                            browser.selectedItems.length == 1 &&
                            !browser.selectedItems.first.isFolder &&
                            browser.selectedItems.first.entry!.kind == 'archive')
                          OutlinedButton.icon(
                            icon: const PyxisIcon('folder-up', size: 14),
                            label: const Text('Extract'),
                            onPressed: () {
                              final selected = browser.selectedItems;
                              if (selected.length == 1 && !selected.first.isFolder) {
                                unawaited(
                                  showExtractDialog(
                                    context,
                                    browser,
                                    selected.first.entry!,
                                  ),
                                );
                              }
                            },
                          ),
                        if (!isPyxisOs && (app.platformInfo.export_ || app.platformInfo.saveToDevice))
                          OutlinedButton.icon(
                            icon: const PyxisIcon('folder-up', size: 14),
                            label: Text(
                              app.platformInfo.saveToDevice ? 'Save to device' : 'Export',
                            ),
                            onPressed: browser.exportSelected,
                          ),
                        if (!readOnly && (features?.delete ?? true))
                          OutlinedButton.icon(
                            icon: PyxisIcon(
                              'trash-2',
                              size: 14,
                              color: p.danger,
                            ),
                            label: Text(
                              'Delete',
                              style: TextStyle(color: p.danger),
                            ),
                            onPressed: () => unawaited(
                              deleteSelection(context, browser),
                            ),
                          ),
                        IconButton(
                          icon: const PyxisIcon('x', size: 16),
                          tooltip: 'Clear selection',
                          onPressed: browser.clearSelection,
                        ),
                      ],
                    ),
                  ),
                // Main body: desktop sidebar + browser content
                Expanded(
                  child: Row(
                    children: [
                      if (!isMobile && browser.sidebarVisible)
                        BrowserSidebar(browser: browser),
                      Expanded(
                        child: items.isEmpty
                            ? GestureDetector(
                                behavior: HitTestBehavior.translucent,
                                onSecondaryTapUp: (d) => unawaited(
                                  showVaultCanvasContextMenu(
                                    context,
                                    globalPosition: d.globalPosition,
                                    app: app,
                                    browser: browser,
                                    onNewTextNote: () =>
                                        unawaited(_onNewTextNote()),
                                    onNewFolder: () => unawaited(
                                      showNewFolderDialog(context, browser),
                                    ),
                                    onAddFiles: () => unawaited(_onAddFiles()),
                                    onAddFolder: () =>
                                        unawaited(_onAddFolder()),
                                  ),
                                ),
                                child: _EmptyBrowserView(
                                  hasFilters: browser.searchQuery.isNotEmpty ||
                                      browser.activeTags.isNotEmpty,
                                  isTimeline:
                                      browser.viewMode == ViewMode.timeline,
                                  onClearFilters: () {
                                    _searchCtrl.clear();
                                    browser.setSearch('');
                                    browser.clearTagFilters();
                                  },
                                  onAddFiles: !readOnly ? _onAddFiles : null,
                                ),
                              )
                            : (widget.galleryBuilder != null
                                ? widget.galleryBuilder!(context, items)
                                : _DefaultItemList(
                                    app: app,
                                    items: items,
                                    browser: browser,
                                    onActivate: _onActivateItem,
                                    onNewTextNote: () =>
                                        unawaited(_onNewTextNote()),
                                    onNewFolder: () => unawaited(
                                      showNewFolderDialog(context, browser),
                                    ),
                                    onAddFiles: () => unawaited(_onAddFiles()),
                                    onAddFolder: () =>
                                        unawaited(_onAddFolder()),
                                  )),
                      ),
                    ],
                  ),
                ),
                // Docked encrypted audio mini-player bar (visible when playing/active)
                AudioMiniPlayerBar(audio: app.audio),
              ],
            ),
            // Drag-and-drop overlay
            if (app.dropOverlayVisible)
              Positioned.fill(
                child: IgnorePointer(
                  child: Container(
                    color: p.overlay,
                    alignment: Alignment.center,
                    child: Container(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 28,
                        vertical: 22,
                      ),
                      decoration: BoxDecoration(
                        color: p.panel,
                        borderRadius: BorderRadius.circular(14),
                        border: Border.all(
                          color: app.dropAccepted ? p.accent : p.danger,
                          width: 2,
                        ),
                      ),
                      child: Text(
                        app.dropAccepted
                            ? 'Drop files to encrypt into "${browser.currentFolder.isEmpty ? 'Vault' : browser.currentFolder}"'
                            : (app.vaultInfo?.readOnly ?? false)
                                ? 'This vault is read-only — cannot drop files here.'
                                : 'Unlock the vault before dropping files.',
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ),
                  ),
                ),
              ),
          ],
        ),
      ),
      ),
      ),
    );
  }
}

class _ActiveFilterBanner extends StatelessWidget {
  const _ActiveFilterBanner({required this.browser, required this.onClear});

  final BrowserController browser;
  final VoidCallback onClear;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final parts = <String>[];
    final q = browser.searchQuery.trim();
    if (q.isNotEmpty) {
      parts.add('"$q"');
    }
    if (browser.activeTags.isNotEmpty) {
      final tags = browser.activeTags.toList()..sort(naturalCompare);
      parts.add(tags.map((t) => '#$t').join(', '));
    }
    final scope = browser.searchWholeVault
        ? 'all vault'
        : (browser.currentFolder.isEmpty ? 'Vault' : browser.currentFolder);
    return Container(
      key: const Key('active-filter-banner'),
      width: double.infinity,
      padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
      decoration: BoxDecoration(
        color: p.accent.withValues(alpha: 0.10),
        border: Border(bottom: BorderSide(color: p.line)),
      ),
      child: Row(
        children: [
          PyxisIcon('search', size: 14, color: p.accent),
          const SizedBox(width: 8),
          Expanded(
            child: Text(
              'Showing matches for ${parts.join(' · ')} ($scope)',
              overflow: TextOverflow.ellipsis,
              style: TextStyle(fontSize: 12.5, color: p.text),
            ),
          ),
          TextButton(
            onPressed: onClear,
            style: TextButton.styleFrom(
              visualDensity: VisualDensity.compact,
              padding: const EdgeInsets.symmetric(horizontal: 8),
            ),
            child: const Text('Clear'),
          ),
        ],
      ),
    );
  }
}

class _EmptyBrowserView extends StatelessWidget {
  const _EmptyBrowserView({
    required this.hasFilters,
    required this.isTimeline,
    required this.onClearFilters,
    this.onAddFiles,
  });

  final bool hasFilters;
  final bool isTimeline;
  final VoidCallback onClearFilters;
  final VoidCallback? onAddFiles;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Center(
      child: Padding(
        padding: const EdgeInsets.all(24),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          children: [
            PyxisIcon(
              hasFilters ? 'search' : 'folder',
              size: 40,
              color: p.muted,
            ),
            const SizedBox(height: 12),
            Text(
              hasFilters
                  ? 'No matching files.'
                  : isTimeline
                  ? 'No photos or videos here.'
                  : 'This folder is empty.',
              style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            if (hasFilters)
              OutlinedButton(
                onPressed: onClearFilters,
                child: const Text('Clear filters'),
              )
            else if (onAddFiles != null)
              FilledButton.icon(
                onPressed: onAddFiles,
                icon: PyxisIcon('plus', size: 16, color: p.onAccent),
                label: const Text('Add files…'),
              ),
          ],
        ),
      ),
    );
  }
}

class _DefaultItemList extends StatelessWidget {
  const _DefaultItemList({
    required this.app,
    required this.items,
    required this.browser,
    required this.onActivate,
    this.onNewTextNote,
    this.onNewFolder,
    this.onAddFiles,
    this.onAddFolder,
  });

  final PyxisAppController app;
  final List<BrowserItem> items;
  final BrowserController browser;
  final void Function(BrowserItem item) onActivate;
  final VoidCallback? onNewTextNote;
  final VoidCallback? onNewFolder;
  final VoidCallback? onAddFiles;
  final VoidCallback? onAddFolder;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return GestureDetector(
      behavior: HitTestBehavior.translucent,
      onSecondaryTapUp: (d) => unawaited(
        showVaultCanvasContextMenu(
          context,
          globalPosition: d.globalPosition,
          app: app,
          browser: browser,
          onNewTextNote: onNewTextNote,
          onNewFolder: onNewFolder,
          onAddFiles: onAddFiles,
          onAddFolder: onAddFolder,
        ),
      ),
      child: ListView.separated(
        itemCount: items.length,
        separatorBuilder: (_, _) => const Divider(height: 1),
        itemBuilder: (context, idx) {
          final item = items[idx];
          final selected = browser.selectedKeys.contains(item.selectionKey);
          final iconName = item.isFolder
              ? 'folder-fill'
              : switch (item.entry!.kind) {
                  'image' => 'image',
                  'video' => 'film',
                  'audio' => 'music',
                  'archive' => 'archive',
                  'disc' => 'disc',
                  'pdf' => 'file-pdf',
                  'text' => 'file-text',
                  _ => 'file',
                };
          return GestureDetector(
            onSecondaryTapUp: (d) => unawaited(
              showVaultItemContextMenu(
                context,
                globalPosition: d.globalPosition,
                app: app,
                browser: browser,
                item: item,
                onOpen: () => onActivate(item),
              ),
            ),
            child: ListTile(
              selected: selected,
              selectedTileColor: p.accent.withValues(alpha: 0.14),
              leading: PyxisIcon(
                iconName,
                size: 20,
                color: selected ? p.accent : p.muted,
              ),
              title: Text(item.name, overflow: TextOverflow.ellipsis),
              subtitle: item.isFolder
                  ? Text(plural(item.fileCount, 'file'))
                  : Text(
                      '${formatSize(item.entry!.size.toInt())}'
                      '${item.entry!.tags.isNotEmpty ? ' · ${item.entry!.tags.join(', ')}' : ''}',
                      style: TextStyle(
                        color: p.muted,
                        fontSize: 12,
                      ),
                    ),
              trailing: Checkbox(
                value: selected,
                onChanged: (_) => browser.toggleSelect(item.selectionKey),
              ),
              onTap: () => onActivate(item),
              onLongPress: () => browser.toggleSelect(item.selectionKey),
            ),
          );
        },
      ),
    );
  }
}
