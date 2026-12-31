import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/backend.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/core/file_date.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/features/browser/progress_panel.dart';
import 'package:pyxis/features/container/cleanup_card.dart';
import 'package:pyxis/features/container/merge_screen.dart';
import 'package:pyxis/features/container/protection_card.dart';
import 'package:pyxis/features/container/remote_vault.dart';
import 'package:pyxis/features/container/synced_vault.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// Vault container details, reserved-capacity growth, compaction, integrity
/// check, and damaged-container recovery/salvage wizard.
class ContainerScreen extends StatefulWidget {
  const ContainerScreen({
    super.key,
    required this.app,
    this.recoveryOnly = false,
  });

  final PyxisAppController app;
  final bool recoveryOnly;

  @override
  State<ContainerScreen> createState() => _ContainerScreenState();
}

class _ContainerScreenState extends State<ContainerScreen> {
  FfiVaultDetails? _details;
  FfiCompactionPlan? _compactionPlan;
  FfiCheckView? _checkReport;
  FfiSalvageView? _salvageReport;
  DuplicateScanResult? _duplicates;
  bool _scanningDuplicates = false;
  bool _findingDates = false;
  PyxisUiError? _error;
  String? _status;
  bool _loading = false;

  /// A grow is running: show its progress (it can take many minutes).
  bool _growing = false;
  bool _includePartial = false;
  final TextEditingController _recoverPassCtrl = TextEditingController();
  final TextEditingController _recoverNameCtrl = TextEditingController();
  late String _recoverPlace = widget.app.platformInfo.vaultsAnywhere
      ? 'default'
      : 'app';

  @override
  void initState() {
    super.initState();
    if (!widget.recoveryOnly) {
      unawaited(_loadDetails());
    }
  }

  @override
  void dispose() {
    _recoverPassCtrl.clear();
    _recoverPassCtrl.dispose();
    _recoverNameCtrl.dispose();
    super.dispose();
  }

  Future<void> _loadDetails() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final details = await widget.app.backend.vaultDetails();
      final compact = await widget.app.backend.containerCompactionPlan();
      if (mounted) {
        setState(() {
          _details = details;
          _compactionPlan = compact;
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _growContainer() async {
    widget.app.progress = null;
    setState(() {
      _loading = true;
      _growing = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final cap = await widget.app.backend.growContainer();
      // The grow's last update must not stay up on the vault screen.
      widget.app.progress = null;
      widget.app.retryFailedVideoThumbs();
      await widget.app.refreshVault();
      await _loadDetails();
      if (mounted) {
        setState(
          () => _status =
              'Container grown to ${formatSize(cap.reservedBytes.toInt())} (${cap.freePages} free pages).',
        );
      }
    } catch (e) {
      widget.app.progress = null;
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) {
        setState(() {
          _loading = false;
          _growing = false;
        });
      }
    }
  }

  Future<void> _openMerge() async {
    await Navigator.of(context).push(
      MaterialPageRoute<void>(builder: (_) => MergeScreen(app: widget.app)),
    );
    if (mounted) await _loadDetails();
  }

  Future<void> _openConvert({required bool toSynced}) =>
      Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => ConvertScreen(
            app: widget.app,
            toSynced: toSynced,
            from: _details?.synced,
          ),
        ),
      );

  Future<void> _compactContainer() async {
    setState(() {
      _loading = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final compacted = await widget.app.backend.compactContainer();
      await widget.app.refreshVault();
      await _loadDetails();
      if (mounted) {
        setState(
          () => _status = compacted != null
              ? 'Compacted container: freed ${formatSize(compacted.freedBytes.toInt())}.'
              : 'Container is already at its smallest capacity bucket.',
        );
      }
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _findDates() async {
    widget.app.clearProgress();
    setState(() {
      _findingDates = _loading = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final res = await widget.app.backend.findDates();
      await widget.app.refreshVault();
      if (mounted) {
        setState(
          () => _status = res.found == 0
              ? 'None of these files says when it was taken.'
              : 'Found the date of ${formatCount(res.found)} of '
                    '${plural(res.lookedAt, 'file')}.',
        );
      }
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (mounted && error.code != 'cancelled') {
        setState(() => _error = error);
      }
    } finally {
      release();
      widget.app.clearProgress();
      if (mounted) setState(() => _findingDates = _loading = false);
    }
  }

  Widget _buildDatesCard(int undated) {
    final p = PyxisPalette.of(context);
    return Card(
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Dates of photos and videos',
              style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 6),
            Text(
              'The vault does not know when ${plural(undated, 'photo or video', 'photos and videos')} '
              'here ${undated == 1 ? 'was' : 'were'} taken. Pyxis can look it up in the files, for the timeline.',
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
            const SizedBox(height: 12),
            if (_findingDates)
              ListenableBuilder(
                listenable: widget.app,
                builder: (context, _) => Padding(
                  padding: const EdgeInsets.only(bottom: 12),
                  child: widget.app.progress == null
                      ? const LinearProgressIndicator()
                      : ProgressPanel(
                          progress: widget.app.progress!,
                          onCancel: widget.app.cancelOperation,
                        ),
                ),
              ),
            OutlinedButton(
              key: const Key('find-dates'),
              onPressed: _loading ? null : _findDates,
              child: Text(_findingDates ? 'Looking…' : 'Find dates'),
            ),
          ],
        ),
      ),
    );
  }

  Future<void> _scanDuplicates() async {
    widget.app.clearProgress();
    setState(() {
      _scanningDuplicates = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final res = await widget.app.backend.findDuplicates();
      if (mounted) {
        setState(() {
          _duplicates = res;
          if (res.groups.isEmpty) {
            _status = 'No duplicate files found in this vault.';
          }
        });
      }
    } catch (e) {
      final error = PyxisUiError.from(e);
      if (mounted && error.code != 'cancelled') {
        setState(() => _error = error);
      }
    } finally {
      release();
      widget.app.clearProgress();
      if (mounted) setState(() => _scanningDuplicates = false);
    }
  }

  Future<void> _deleteDuplicateIds(List<String> ids, String label) async {
    if (ids.isEmpty) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('Remove duplicate copies?'),
        content: Text(
          'Permanently delete $label from the encrypted vault? At least one copy of every file will be kept.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(ctx).pop(false),
            child: const Text('Cancel'),
          ),
          FilledButton(
            style: FilledButton.styleFrom(
              backgroundColor: PyxisPalette.of(ctx).danger,
            ),
            onPressed: () => Navigator.of(ctx).pop(true),
            child: const Text('Delete copies'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    setState(() {
      _loading = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final res = await widget.app.backend.fmDelete([
        for (final id in ids) FfiItemRef.entry(id: id),
      ]);
      await widget.app.refreshVault();
      final details = await widget.app.backend.vaultDetails();
      final compact = await widget.app.backend.containerCompactionPlan();
      // Not a new scan: that would read every file of the vault again.
      final sizes = {
        for (final e in widget.app.entryList?.entries ?? const <FfiEntryInfo>[])
          e.id: e.size.toInt(),
      };
      if (mounted) {
        setState(() {
          _details = details;
          _compactionPlan = compact;
          _duplicates = _duplicates?.stillIn(sizes);
          _status =
              'Deleted ${plural(res.deleted.toInt(), 'duplicate file')}.'
              '${compact != null ? ' Run Compact above to reclaim ${formatSize(compact.freedBytes.toInt())} on disk.' : ''}';
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _runCheck() async {
    setState(() {
      _loading = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      final report = await widget.app.backend.checkContainer();
      widget.app.clearProgress();
      if (mounted) setState(() => _checkReport = report);
    } catch (e) {
      widget.app.clearProgress();
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) setState(() => _loading = false);
    }
  }

  Future<void> _runRecover() async {
    final pass = _recoverPassCtrl.text;
    if (pass.isEmpty) {
      setState(
        () => _error = PyxisUiError(
          code: 'invalid-input',
          message: 'Enter a password for the recovered vault.',
        ),
      );
      return;
    }
    setState(() {
      _loading = true;
      _error = null;
      _status = null;
    });
    final release = widget.app.autoLock.beginHold();
    try {
      String? dest;
      if (widget.app.platformInfo.platform == 'android') {
        final name = _recoverNameCtrl.text.trim();
        if (name.isEmpty) {
          throw PyxisUiError(
            code: 'invalid-input',
            message: 'Enter a name for the recovered vault.',
          );
        }
        dest = await widget.app.backend.recoverDestFromName(
          name,
          place: _recoverPlace,
        );
      } else {
        dest = await widget.app.backend.pickRecoverDest();
      }
      if (dest == null || dest.isEmpty) return;
      final salvage = await widget.app.backend.recoverContainer(
        dest: dest,
        password: pass,
        includePartial: _includePartial,
      );
      _recoverPassCtrl.clear();
      widget.app.clearProgress();
      if (mounted) {
        setState(() {
          _salvageReport = salvage;
          _status =
              'Recovered ${plural(salvage.recovered.length, 'file')} to ${salvage.dest}.';
        });
      }
    } catch (e) {
      widget.app.clearProgress();
      if (mounted) setState(() => _error = PyxisUiError.from(e));
    } finally {
      release();
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final details = _details;
    final compact = _compactionPlan;
    final readOnly = widget.app.vaultInfo?.readOnly ?? false;
    final isRemote = widget.app.vaultInfo?.remote ?? false;
    final entries = widget.app.entryList?.entries ?? const [];
    final undated = entries.where((e) => e.lacksTakenDate).length;
    final isAndroid = widget.app.platformInfo.platform == 'android';

    return Scaffold(
      appBar: AppBar(
        title: Text(
          widget.recoveryOnly
              ? 'Check & Recover Vault'
              : 'Vault Info & Maintenance',
        ),
      ),
      body: ListView(
        padding: const EdgeInsets.all(20),
        children: [
          if (_growing)
            ListenableBuilder(
              listenable: widget.app,
              builder: (context, _) {
                final progress = widget.app.progress;
                if (progress == null) return const LinearProgressIndicator();
                return Padding(
                  padding: const EdgeInsets.only(bottom: 14),
                  child: ProgressPanel(progress: progress),
                );
              },
            )
          else if (_loading)
            const LinearProgressIndicator(),
          if (_error != null) ...[
            PyxisErrorBanner(
              error: _error!,
              onDismiss: () => setState(() => _error = null),
            ),
            const SizedBox(height: 14),
          ],
          if (_status != null) ...[
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: p.success.withValues(alpha: 0.12),
                border: Border.all(
                  color: p.success.withValues(alpha: 0.45),
                ),
                borderRadius: BorderRadius.circular(8),
              ),
              child: Text(
                _status!,
                style: TextStyle(color: p.success),
              ),
            ),
            const SizedBox(height: 14),
          ],
          if (!widget.recoveryOnly && details != null) ...[
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Vault details',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 10),
                    _InfoRow('Folder', details.folder, monospace: true),
                    _InfoRow('Cipher', details.algorithm),
                    _InfoRow(
                      'Argon2id KDF',
                      '${details.kdfMemoryKib ~/ 1024} MiB · ${details.kdfIterations} passes · ${details.kdfParallelism} lane(s)'
                          '${details.strength != null ? ' (${details.strength})' : ''}',
                    ),
                    if (details.reservedBytes != null)
                      _InfoRow(
                        'Reserved container size',
                        formatSize(details.reservedBytes!.toInt()),
                      ),
                    if (details.pageCount != null && details.freePages != null)
                      _InfoRow(
                        'Container pages',
                        '${details.freePages} free of ${details.pageCount} (${formatSize(details.pageSize ?? 0)} / page)',
                      ),
                    if (details.synced case final synced?) ...[
                      _InfoRow(
                        'Layout',
                        synced.hideUsed
                            ? 'For a synced folder, hides how full it is'
                            : 'For a synced folder, its size shows how full it is',
                      ),
                      _InfoRow('Most it can hold', synced.large ? '4 TiB' : '1 TiB'),
                      _InfoRow(
                        'Size of all its files',
                        formatSize(synced.totalBytes.toInt()),
                      ),
                      _InfoRow('In use', formatSize(synced.usedBytes.toInt())),
                    ],
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
          ],
          // Nothing else can be done with a vault in another app.
          if (isRemote) RemoteVaultCard(app: widget.app),
          if (!isRemote && !widget.recoveryOnly && details != null) ...[
            if (details.synced == null) ...[
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      const Text(
                        'Container capacity',
                        style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                      ),
                      const SizedBox(height: 8),
                      Wrap(
                        spacing: 10,
                        runSpacing: 10,
                        children: [
                          if (details.nextReservedBytes != null)
                            OutlinedButton(
                              onPressed: (_loading || readOnly) ? null : _growContainer,
                              child: Text(
                                'Grow to ${formatSize(details.nextReservedBytes!.toInt())}',
                              ),
                            ),
                          OutlinedButton(
                            onPressed: (_loading || readOnly || compact == null)
                                ? null
                                : _compactContainer,
                            child: Text(
                              compact != null
                                  ? 'Compact (save ${formatSize(compact.freedBytes.toInt())})'
                                  : 'Compact (already minimal)',
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 14),
            ] else ...[
              CleanupCard(
                app: widget.app,
                onDone: () => unawaited(_loadDetails()),
              ),
              const SizedBox(height: 14),
            ],
            if (details.protection case final protection?) ...[
              ProtectionCard(
                app: widget.app,
                protection: protection,
                onDone: _loadDetails,
              ),
              const SizedBox(height: 14),
            ],
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Other copies',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Take the changes from a conflict copy that a sync app made, or from another vault, into this one.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    const SizedBox(height: 12),
                    OutlinedButton(
                      key: const Key('open-merge'),
                      onPressed: (_loading || readOnly) ? null : _openMerge,
                      child: const Text('Merge another copy…'),
                    ),
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
            // pyxisOS has no second place to copy to, and no synced folders.
            if (!isPyxisOs) ...[
              Card(
                child: Padding(
                  padding: const EdgeInsets.all(16),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        details.synced == null
                            ? 'Use it in a synced folder'
                            : 'Copy into a new vault',
                        style: const TextStyle(
                          fontSize: 16,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 6),
                      Text(
                        details.synced == null
                            ? 'Every change to this vault makes a sync app upload much of one large file again. A vault made for a synced folder uploads only what is new.'
                            : 'With a new master key, if someone may have an old copy of this vault and its old password. Or with a single file of a fixed size, which every Pyxis version can open.',
                        style: TextStyle(color: p.muted, fontSize: 13),
                      ),
                      const SizedBox(height: 12),
                      Wrap(
                        spacing: 10,
                        runSpacing: 10,
                        children: [
                          if (details.synced != null)
                            OutlinedButton(
                              key: const Key('open-new-key'),
                              onPressed: _loading
                                  ? null
                                  : () => _openConvert(toSynced: true),
                              child: const Text('With a new master key…'),
                            ),
                          OutlinedButton(
                            key: const Key('open-convert'),
                            onPressed: _loading
                                ? null
                                : () => _openConvert(
                                    toSynced: details.synced == null,
                                  ),
                            child: Text(
                              details.synced == null
                                  ? 'Copy into a new vault…'
                                  : 'With a single file…',
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 14),
            ],
            if (!readOnly && undated > 0) ...[
              _buildDatesCard(undated),
              const SizedBox(height: 14),
            ],
            // Encrypted content-hash duplicate finder card
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Duplicate files',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Streams encrypted entries through an ephemeral per-scan content digest in RAM to find exact byte-for-byte duplicates.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    const SizedBox(height: 12),
                    if (_scanningDuplicates)
                      ListenableBuilder(
                        listenable: widget.app,
                        builder: (context, _) {
                          final progress = widget.app.progress;
                          return Padding(
                            padding: const EdgeInsets.only(bottom: 12),
                            child: progress == null
                                ? const LinearProgressIndicator()
                                : ProgressPanel(
                                    progress: progress,
                                    onCancel: widget.app.cancelOperation,
                                  ),
                          );
                        },
                      ),
                    Wrap(
                      spacing: 10,
                      runSpacing: 10,
                      children: [
                        OutlinedButton(
                          onPressed: (_loading || _scanningDuplicates)
                              ? null
                              : _scanDuplicates,
                          child: Text(
                            _scanningDuplicates
                                ? 'Scanning…'
                                : 'Scan for duplicates',
                          ),
                        ),
                        if (_duplicates != null &&
                            _duplicates!.groups.isNotEmpty &&
                            !readOnly)
                          FilledButton(
                            style: FilledButton.styleFrom(
                              backgroundColor: p.danger,
                            ),
                            onPressed: (_loading || _scanningDuplicates)
                                ? null
                                : () {
                                    final extraIds = <String>[
                                      for (final g in _duplicates!.groups)
                                        for (final e in g.entries.skip(1)) e.id,
                                    ];
                                    unawaited(
                                      _deleteDuplicateIds(
                                        extraIds,
                                        '${plural(extraIds.length, 'duplicate copy')} (${formatSize(_duplicates!.reclaimableBytes)})',
                                      ),
                                    );
                                  },
                            child: Text(
                              'Delete all ${_duplicates!.duplicateFiles} duplicates (${formatSize(_duplicates!.reclaimableBytes)})',
                            ),
                          ),
                      ],
                    ),
                    if (_duplicates != null && _duplicates!.groups.isNotEmpty) ...[
                      const SizedBox(height: 14),
                      Text(
                        'Found ${plural(_duplicates!.duplicateFiles, 'duplicate file')} in ${plural(_duplicates!.groups.length, 'group')} · ${formatSize(_duplicates!.reclaimableBytes)} reclaimable',
                        style: const TextStyle(
                          fontSize: 13,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                      const SizedBox(height: 10),
                      for (final group in _duplicates!.groups)
                        Container(
                          margin: const EdgeInsets.only(bottom: 10),
                          padding: const EdgeInsets.all(10),
                          decoration: BoxDecoration(
                            color: p.panel2,
                            borderRadius: BorderRadius.circular(8),
                            border: Border.all(color: p.line),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                '${group.entries.length} identical copies · ${formatSize(group.size)} each',
                                style: TextStyle(
                                  fontSize: 12,
                                  color: p.muted,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                              const SizedBox(height: 6),
                              for (var i = 0; i < group.entries.length; i++)
                                Padding(
                                  padding: const EdgeInsets.symmetric(
                                    vertical: 3,
                                  ),
                                  child: Row(
                                    children: [
                                      Expanded(
                                        child: Text(
                                          group.entries[i].name,
                                          overflow: TextOverflow.ellipsis,
                                          style: const TextStyle(fontSize: 13),
                                        ),
                                      ),
                                      const SizedBox(width: 8),
                                      if (i == 0)
                                        Container(
                                          padding: const EdgeInsets.symmetric(
                                            horizontal: 8,
                                            vertical: 2,
                                          ),
                                          decoration: BoxDecoration(
                                            color: p.success
                                                .withValues(alpha: 0.14),
                                            borderRadius: BorderRadius.circular(
                                              6,
                                            ),
                                          ),
                                          child: Text(
                                            'Keep',
                                            style: TextStyle(
                                              fontSize: 11,
                                              color: p.success,
                                              fontWeight: FontWeight.w600,
                                            ),
                                          ),
                                        )
                                      else if (!readOnly)
                                        TextButton(
                                          onPressed:
                                              (_loading || _scanningDuplicates)
                                              ? null
                                              : () => unawaited(
                                                  _deleteDuplicateIds(
                                                    [group.entries[i].id],
                                                    '"${group.entries[i].name}"',
                                                  ),
                                                ),
                                          child: Text(
                                            'Delete',
                                            style: TextStyle(
                                              color: p.danger,
                                              fontSize: 12,
                                            ),
                                          ),
                                        ),
                                    ],
                                  ),
                                ),
                            ],
                          ),
                        ),
                    ],
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
          ],
          if (!isRemote) ...[
            // Integrity check card
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Integrity check',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      details?.synced == null
                          ? 'Verifies the vault header, both superblock slots, encrypted index, and every authenticated page.'
                          : 'Verifies the vault header, encrypted index, and every authenticated page, and whether everything is synced.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    const SizedBox(height: 12),
                    FilledButton(
                      onPressed: _loading ? null : _runCheck,
                      child: const Text('Run integrity check'),
                    ),
                    if (_checkReport != null) ...[
                      const SizedBox(height: 14),
                      _InfoRow(
                        'Overall status',
                        _checkReport!.fullyOk ? 'Healthy (all authentic)' : 'Issues found',
                      ),
                      if (_checkReport!.repairedPages > BigInt.zero)
                        _InfoRow(
                          'Damaged pages',
                          '${_checkReport!.repairedPages}, but nothing in them is lost: use Check and repair above',
                        ),
                      if (_checkReport!.syncStatus case final sync?)
                        _InfoRow(
                          'Synced',
                          describeSync(sync) ??
                              (sync.others > BigInt.zero
                                  ? 'Changes from another device are still to be merged'
                                  : 'Completely'),
                        ),
                      _InfoRow('Header', _checkReport!.headerOk ? 'OK' : 'Damaged'),
                      _InfoRow('Index', _checkReport!.indexOk ? 'OK' : 'Damaged'),
                      _InfoRow(
                        'Healthy files',
                        '${_checkReport!.healthy.length}',
                      ),
                      _InfoRow(
                        'Partial files',
                        '${_checkReport!.partial.length}',
                      ),
                      _InfoRow(
                        'Damaged files',
                        '${_checkReport!.damaged.length}',
                      ),
                    ],
                  ],
                ),
              ),
            ),
            const SizedBox(height: 14),
            // Recovery / salvage card
            Card(
              child: Padding(
                padding: const EdgeInsets.all(16),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Text(
                      'Recover into a new vault',
                      style: TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
                    ),
                    const SizedBox(height: 6),
                    Text(
                      'Copies all authentic files from this container into a brand-new encrypted vault without modifying the original.',
                      style: TextStyle(color: p.muted, fontSize: 13),
                    ),
                    const SizedBox(height: 12),
                    if (isAndroid)
                      NewVaultPlaceFields(
                        name: _recoverNameCtrl,
                        nameLabel: 'New recovered vault name',
                        nameHint: 'Recovered',
                        place: _recoverPlace,
                        placeKey: const Key('recover-place'),
                        vaultsAnywhere: widget.app.platformInfo.vaultsAnywhere,
                        onPlaceChanged: _loading
                            ? null
                            : (v) => setState(() => _recoverPlace = v),
                      ),
                    TextField(
                      enableIMEPersonalizedLearning: false,
                      enableSuggestions: false,
                      autocorrect: false,
                      controller: _recoverPassCtrl,
                      obscureText: true,
                      decoration: const InputDecoration(
                        labelText: 'Password for the new recovered vault',
                      ),
                    ),
                    const SizedBox(height: 8),
                    CheckboxListTile(
                      contentPadding: EdgeInsets.zero,
                      value: _includePartial,
                      onChanged: (v) =>
                          setState(() => _includePartial = v ?? false),
                      title: const Text('Include partially authentic files'),
                    ),
                    const SizedBox(height: 8),
                    OutlinedButton(
                      onPressed: _loading ? null : _runRecover,
                      child: Text(
                        isAndroid
                            ? 'Recover into new vault'
                            : 'Choose destination & recover…',
                      ),
                    ),
                    if (_salvageReport != null) ...[
                      const SizedBox(height: 12),
                      _InfoRow('Destination', _salvageReport!.dest, monospace: true),
                      _InfoRow(
                        'Recovered',
                        '${_salvageReport!.recovered.length}',
                      ),
                      _InfoRow(
                        'Partial recovered',
                        '${_salvageReport!.partialRecovered.length}',
                      ),
                      _InfoRow('Lost', '${_salvageReport!.lost.length}'),
                      for (final note in notRecovered(_salvageReport!))
                        Padding(
                          padding: const EdgeInsets.only(top: 8),
                          child: Text(
                            note,
                            style: TextStyle(color: p.warning, fontSize: 13),
                          ),
                        ),
                    ],
                  ],
                ),
              ),
            ),
          ],
        ],
      ),
    );
  }
}

class _InfoRow extends StatelessWidget {
  const _InfoRow(this.label, this.value, {this.monospace = false});

  final String label;
  final String value;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Padding(
      padding: const EdgeInsets.symmetric(vertical: 4),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 150,
            child: Text(
              label,
              style: TextStyle(color: p.muted, fontSize: 13),
            ),
          ),
          Expanded(
            child: SelectableText(
              value,
              style: TextStyle(
                fontFamily: monospace ? 'monospace' : null,
                fontSize: 13,
              ),
            ),
          ),
        ],
      ),
    );
  }
}
