import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/tv/tv_dialogs.dart';
import 'package:pyxis/tv/tv_models.dart';
import 'package:pyxis/tv/tv_theme.dart';

const List<int> _kTvAutoLockMinutes = [1, 5, 15, 30];

/// 10-foot read-only Android TV settings screen.
///
/// Covers ciphertext cache limits & clearing, saved remote vault credential
/// modes & removal, idle auto-lock timeout, and dark surface / accent theme.
class TvSettingsScreen extends StatelessWidget {
  const TvSettingsScreen({
    super.key,
    required this.app,
    required this.sources,
    required this.onBack,
  });

  final PyxisAppController app;
  final TvSourcesController sources;
  final VoidCallback onBack;

  Future<void> _setAutoLock({int? minutes, bool? whilePlaying}) async {
    final s = app.settings;
    await app.saveSettings(
      FfiSettingsInput(
        autoLockMinutes: minutes ?? s.autoLockMinutes,
        lockWhenHidden: s.lockWhenHidden,
        playbackKeepsUnlocked: whilePlaying ?? s.playbackKeepsUnlocked,
        rememberLastVault: s.rememberLastVault,
        wipeAfterImport: s.wipeAfterImport,
        containerGrow: s.containerGrow,
        deleteAfterImport: s.deleteAfterImport,
        deleteForGood: s.deleteForGood,
        themeMode: app.themeMode.id,
        darkSurface: app.darkSurface.id,
        lightSurface: app.lightSurface.id,
        accentPreset: app.accentPreset.id,
        customAccentHex: app.customAccentHex ?? '',
        uiDensity: app.uiDensity.id,
        textScale: app.textScale.id,
        reducedMotion: app.reducedMotion,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: Listenable.merge([app, sources]),
      builder: (context, _) {
        return Focus(
          canRequestFocus: false,
          skipTraversal: true,
          onKeyEvent: (_, event) {
            if (event is KeyDownEvent && isTvBackKey(event.logicalKey)) {
              onBack();
              return KeyEventResult.handled;
            }
            return KeyEventResult.ignored;
          },
          child: TvOverscanScaffold(
            body: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    TvActionButton(
                      label: 'Back',
                      icon: 'arrow-left',
                      compact: true,
                      autofocus: true,
                      onPressed: onBack,
                    ),
                    const SizedBox(width: 16),
                    Text(
                      'TV Settings',
                      style: TextStyle(
                        color: p.text,
                        fontSize: 28,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const Spacer(),
                    TvBadge(
                      label: 'Read-Only Mode',
                      color: p.panel2,
                      textColor: p.muted,
                    ),
                  ],
                ),
                const SizedBox(height: 22),
                Expanded(
                  child: ListView(
                    children: [
                      _SectionCard(
                        title: 'Ciphertext Cache',
                        subtitle:
                            'Parts of vaults on servers are kept on this TV for faster seeking, encrypted as they came. Nothing decrypted is ever written to disk. The limit is for each vault.',
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                for (final limit in TvCacheLimit.values)
                                  TvActionButton(
                                    label: limit.label,
                                    compact: true,
                                    selected: sources.cacheLimit == limit,
                                    onPressed: () =>
                                        unawaited(sources.setCacheLimit(limit)),
                                  ),
                              ],
                            ),
                            const SizedBox(height: 14),
                            Row(
                              children: [
                                Text(
                                  'Cached ciphertext: ${formatSize(sources.cachedCiphertextBytes)}',
                                  style: TextStyle(
                                    color: p.text,
                                    fontSize: 15,
                                    fontWeight: FontWeight.w600,
                                  ),
                                ),
                                const Spacer(),
                                TvActionButton(
                                  label: 'Delete cached ciphertext',
                                  icon: 'trash-2',
                                  variant: TvActionVariant.danger,
                                  compact: true,
                                  onPressed: () =>
                                      unawaited(sources.clearCache()),
                                ),
                              ],
                            ),
                            if (sources.cacheProblem case final problem?) ...[
                              const SizedBox(height: 10),
                              Text(
                                problem,
                                style: TextStyle(color: p.danger, fontSize: 15),
                              ),
                            ],
                          ],
                        ),
                      ),
                      const SizedBox(height: 18),
                      _SectionCard(
                        title: 'Saved Remote Vaults',
                        subtitle:
                            'Switch a profile between saved Keystore credentials and Ask every time, or remove it.',
                        child: sources.remoteProfiles.isEmpty
                            ? Text(
                                'No remote vault profiles saved.',
                                style: TextStyle(color: p.muted, fontSize: 14),
                              )
                            : Column(
                                children: [
                                  for (
                                    var i = 0;
                                    i < sources.remoteProfiles.length;
                                    i++
                                  ) ...[
                                    if (i > 0) const SizedBox(height: 12),
                                    _ProfileSettingRow(
                                      key: ValueKey(
                                        sources.remoteProfiles[i].id,
                                      ),
                                      profile: sources.remoteProfiles[i],
                                      sources: sources,
                                    ),
                                  ],
                                ],
                              ),
                      ),
                      const SizedBox(height: 18),
                      _SectionCard(
                        title: 'Auto-Lock Idle Timeout',
                        subtitle:
                            'Locks the vault when nobody has pressed a button for this long.',
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                for (final mins in _kTvAutoLockMinutes)
                                  TvActionButton(
                                    label: '$mins min',
                                    compact: true,
                                    selected:
                                        app.settings.autoLockMinutes == mins,
                                    onPressed: () => unawaited(
                                      _setAutoLock(minutes: mins),
                                    ),
                                  ),
                              ],
                            ),
                            const SizedBox(height: 14),
                            Text(
                              'While a video, music or a slideshow is playing',
                              style: TextStyle(
                                color: p.text,
                                fontSize: 15,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 10),
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                for (final (label, keeps) in const [
                                  ('Lock anyway', false),
                                  ('Stay unlocked', true),
                                ])
                                  TvActionButton(
                                    key: ValueKey('tv_playback_lock_$keeps'),
                                    label: label,
                                    compact: true,
                                    selected:
                                        app.settings.playbackKeepsUnlocked ==
                                        keeps,
                                    onPressed: () => unawaited(
                                      _setAutoLock(whilePlaying: keeps),
                                    ),
                                  ),
                              ],
                            ),
                          ],
                        ),
                      ),
                      const SizedBox(height: 18),
                      _SectionCard(
                        title: 'Appearance',
                        subtitle: 'Choose a dark TV surface and focus accent.',
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              'Dark Surface',
                              style: TextStyle(
                                color: p.text,
                                fontSize: 15,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 10),
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                for (final surface in PyxisDarkSurface.values)
                                  TvActionButton(
                                    label: surface.label,
                                    compact: true,
                                    selected: app.darkSurface == surface,
                                    onPressed: () =>
                                        app.setDarkSurface(surface),
                                  ),
                              ],
                            ),
                            const SizedBox(height: 16),
                            Text(
                              'Accent Color',
                              style: TextStyle(
                                color: p.text,
                                fontSize: 15,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 10),
                            Wrap(
                              spacing: 10,
                              runSpacing: 10,
                              children: [
                                for (final accent in PyxisAccentPreset.values)
                                  TvActionButton(
                                    label: accent.label,
                                    compact: true,
                                    selected: app.accentPreset == accent,
                                    onPressed: () =>
                                        app.setAccentPreset(accent),
                                  ),
                              ],
                            ),
                          ],
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
          ),
        );
      },
    );
  }
}

class _SectionCard extends StatelessWidget {
  const _SectionCard({
    required this.title,
    required this.subtitle,
    required this.child,
  });

  final String title;
  final String subtitle;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(20),
      decoration: BoxDecoration(
        color: p.panel,
        borderRadius: BorderRadius.circular(14),
        border: Border.all(color: p.line),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Text(
            title,
            style: TextStyle(
              color: p.text,
              fontSize: 20,
              fontWeight: FontWeight.w700,
            ),
          ),
          const SizedBox(height: 4),
          Text(subtitle, style: TextStyle(color: p.muted, fontSize: 14)),
          const SizedBox(height: 14),
          child,
        ],
      ),
    );
  }
}

class _ProfileSettingRow extends StatefulWidget {
  const _ProfileSettingRow({
    super.key,
    required this.profile,
    required this.sources,
  });

  final TvRemoteProfile profile;
  final TvSourcesController sources;

  @override
  State<_ProfileSettingRow> createState() => _ProfileSettingRowState();
}

class _ProfileSettingRowState extends State<_ProfileSettingRow> {
  String? _error;

  Future<void> _switchMode() async {
    setState(() => _error = null);
    try {
      await switchTvCredentialMode(context, widget.sources, widget.profile);
    } catch (e) {
      if (mounted) setState(() => _error = tvErrorText(e));
    }
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final profile = widget.profile;

    return Container(
      padding: const EdgeInsets.all(14),
      decoration: BoxDecoration(
        color: p.panel2,
        borderRadius: BorderRadius.circular(10),
        border: Border.all(color: p.line),
      ),
      child: Row(
        children: [
          Expanded(
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Row(
                  children: [
                    Text(
                      profile.label,
                      style: TextStyle(
                        color: p.text,
                        fontSize: 16,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const SizedBox(width: 8),
                    TvBadge(
                      label: profile.protocol.badgeLabel,
                      color: p.accent.withValues(alpha: 0.16),
                      textColor: p.accent,
                    ),
                    const SizedBox(width: 8),
                    TvBadge(
                      label: profile.credentialMode.shortLabel,
                      color: p.panel,
                      textColor: p.text,
                    ),
                  ],
                ),
                const SizedBox(height: 4),
                Text(
                  profile.endpointSummary,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: TextStyle(color: p.muted, fontSize: 13),
                ),
                if (_error != null) ...[
                  const SizedBox(height: 4),
                  Text(
                    _error!,
                    style: TextStyle(color: p.danger, fontSize: 13),
                  ),
                ],
              ],
            ),
          ),
          const SizedBox(width: 12),
          TvActionButton(
            label: tvCredentialSwitchLabel(profile),
            compact: true,
            onPressed: () => unawaited(_switchMode()),
          ),
          const SizedBox(width: 10),
          TvActionButton(
            label: 'Remove',
            variant: TvActionVariant.danger,
            compact: true,
            onPressed: () => unawaited(
              confirmRemoveTvRemote(context, widget.sources, profile),
            ),
          ),
        ],
      ),
    );
  }
}
