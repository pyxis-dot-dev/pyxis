import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/media/video_playlist.dart';

/// Speed presets offered in the settings panel and stepped by `[` / `]`.
const List<double> kVideoSpeeds = [
  0.25,
  0.5,
  0.75,
  1.0,
  1.25,
  1.5,
  1.75,
  2.0,
  3.0,
];

/// How the picture fills the screen.
enum VideoFit {
  fit('Fit', BoxFit.contain),
  fill('Fill', BoxFit.cover),
  stretch('Stretch', BoxFit.fill);

  const VideoFit(this.label, this.boxFit);
  final String label;
  final BoxFit boxFit;
}

/// Aspect-ratio overrides; `null` keeps the video's own.
const List<(double?, String)> kVideoAspects = [
  (null, 'Auto'),
  (16 / 9, '16:9'),
  (4 / 3, '4:3'),
  (21 / 9, '21:9'),
  (1.0, '1:1'),
  (9 / 16, '9:16'),
];

String formatRate(double rate) {
  final fixed = rate.toStringAsFixed(2);
  final trimmed = fixed.replaceFirst(RegExp(r'\.?0+$'), '');
  return '$trimmed×';
}

String repeatLabel(VideoRepeatMode mode) => switch (mode) {
  VideoRepeatMode.off => 'Repeat off',
  VideoRepeatMode.all => 'Repeat all',
  VideoRepeatMode.one => 'Repeat one',
};

String repeatIcon(VideoRepeatMode mode) =>
    mode == VideoRepeatMode.one ? 'repeat-1' : 'repeat';

/// One keyboard shortcut row in the help panel.
typedef VideoShortcut = (String keys, String action);

const List<VideoShortcut> kVideoShortcuts = [
  ('Space / K', 'Play or pause'),
  ('← / →', 'Back / forward 5 s'),
  ('J / L', 'Back / forward 10 s'),
  (', / .', 'Previous / next frame'),
  ('Home / End', 'Start / end'),
  ('1 – 9', 'Jump to 10 – 90 %'),
  ('↑ / ↓', 'Volume up / down'),
  ('M', 'Mute'),
  ('[ / ]', 'Slower / faster'),
  ('Backspace', 'Normal speed'),
  ('+ / −', 'Zoom in / out'),
  ('Z', 'Reset zoom'),
  ('Ctrl + scroll', 'Zoom at pointer'),
  ('Scroll', 'Volume'),
  ('N / P', 'Next / previous video'),
  ('Q', 'Playlist'),
  ('S', 'Shuffle'),
  ('R', 'Repeat off / all / one'),
  ('A', 'A-B loop: set A, set B, clear'),
  ('C', 'Subtitles'),
  ('F / double-click', 'Fullscreen'),
  ('Esc', 'Close panel, exit fullscreen, back'),
  ('Click', 'Play or pause'),
  ('Hold on the picture', '2× speed while held'),
  ('Double-tap left / right', 'Back / forward 10 s (touch)'),
  ('Pinch', 'Zoom (touch)'),
  ('? / H', 'This list'),
];

/// Side sheet frame shared by the player's panels.
class VideoPanelFrame extends StatelessWidget {
  const VideoPanelFrame({
    super.key,
    required this.title,
    required this.onClose,
    required this.child,
    this.subtitle,
    this.actions = const [],
  });

  final String title;
  final String? subtitle;
  final VoidCallback onClose;
  final List<Widget> actions;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Material(
      color: p.panel.withValues(alpha: 0.97),
      elevation: 12,
      shape: Border(left: BorderSide(color: p.line)),
      child: SafeArea(
        left: false,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 10, 6, 6),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      mainAxisSize: MainAxisSize.min,
                      children: [
                        Text(
                          title,
                          style: const TextStyle(
                            fontSize: 16,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                        if (subtitle != null)
                          Text(
                            subtitle!,
                            style: TextStyle(fontSize: 12, color: p.muted),
                          ),
                      ],
                    ),
                  ),
                  ...actions,
                  IconButton(
                    icon: const PyxisIcon('x', size: 18),
                    tooltip: 'Close panel',
                    onPressed: onClose,
                  ),
                ],
              ),
            ),
            Divider(height: 1, color: p.line),
            Expanded(child: child),
          ],
        ),
      ),
    );
  }
}

/// The playlist: every video the player can move between, in play order.
class VideoPlaylistPanel extends StatefulWidget {
  const VideoPlaylistPanel({
    super.key,
    required this.videos,
    required this.playlist,
    required this.media,
    required this.thumbVersion,
    required this.onSelect,
    required this.onToggleShuffle,
    required this.onCycleRepeat,
    required this.onClose,
  });

  final List<FfiEntryInfo> videos;
  final VideoPlaylist playlist;
  final MediaSession? media;
  final int Function(String entryId) thumbVersion;
  final ValueChanged<int> onSelect;
  final VoidCallback onToggleShuffle;
  final VoidCallback onCycleRepeat;
  final VoidCallback onClose;

  @override
  State<VideoPlaylistPanel> createState() => _VideoPlaylistPanelState();
}

class _VideoPlaylistPanelState extends State<VideoPlaylistPanel> {
  static const double _rowHeight = 68;
  late final ScrollController _scroll;

  @override
  void initState() {
    super.initState();
    final pos = widget.playlist.order.indexOf(widget.playlist.index);
    _scroll = ScrollController(
      initialScrollOffset: ((pos - 2) * _rowHeight).clamp(0, double.infinity),
    );
  }

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final playlist = widget.playlist;
    final order = playlist.order;
    final pos = order.indexOf(playlist.index);
    return VideoPanelFrame(
      title: 'Playlist',
      subtitle:
          '${pos + 1} of ${order.length}'
          '${playlist.shuffle ? ' · shuffled' : ''}',
      onClose: widget.onClose,
      actions: [
        IconButton(
          isSelected: playlist.shuffle,
          icon: PyxisIcon(
            'shuffle',
            size: 18,
            color: playlist.shuffle ? p.accent : null,
          ),
          tooltip: playlist.shuffle ? 'Shuffle on (S)' : 'Shuffle off (S)',
          onPressed: widget.onToggleShuffle,
        ),
        IconButton(
          isSelected: playlist.repeat != VideoRepeatMode.off,
          icon: PyxisIcon(
            repeatIcon(playlist.repeat),
            size: 18,
            color: playlist.repeat != VideoRepeatMode.off ? p.accent : null,
          ),
          tooltip: '${repeatLabel(playlist.repeat)} (R)',
          onPressed: widget.onCycleRepeat,
        ),
      ],
      child: ListView.builder(
        controller: _scroll,
        itemExtent: _rowHeight,
        itemCount: order.length,
        itemBuilder: (context, i) {
          final index = order[i];
          final entry = widget.videos[index];
          final current = index == playlist.index;
          final media = widget.media;
          return InkWell(
            onTap: () => widget.onSelect(index),
            child: Container(
              color: current ? p.accent.withValues(alpha: 0.14) : null,
              padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 7),
              child: Row(
                children: [
                  SizedBox(
                    width: 22,
                    child: current
                        ? PyxisIcon('play', size: 12, color: p.accent)
                        : Text(
                            '${i + 1}',
                            style: TextStyle(fontSize: 11, color: p.muted),
                          ),
                  ),
                  ClipRRect(
                    borderRadius: BorderRadius.circular(6),
                    child: Container(
                      width: 96,
                      height: 54,
                      color: Colors.black,
                      child: media == null
                          ? Center(
                              child: PyxisIcon(
                                'film',
                                size: 18,
                                color: p.muted,
                              ),
                            )
                          : Image(
                              image: media.thumbnailProvider(
                                entry.id,
                                cacheBuster: widget.thumbVersion(entry.id),
                              ),
                              fit: BoxFit.cover,
                              gaplessPlayback: true,
                              errorBuilder: (_, _, _) => Center(
                                child: PyxisIcon(
                                  'film',
                                  size: 18,
                                  color: p.muted,
                                ),
                              ),
                            ),
                    ),
                  ),
                  const SizedBox(width: 10),
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      mainAxisAlignment: MainAxisAlignment.center,
                      children: [
                        Text(
                          entry.name.split('/').last,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontSize: 13,
                            fontWeight: current
                                ? FontWeight.w600
                                : FontWeight.w400,
                            color: current ? p.accent : null,
                          ),
                        ),
                        Text(
                          formatSize(entry.size.toInt()),
                          style: TextStyle(fontSize: 11, color: p.muted),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          );
        },
      ),
    );
  }
}

/// A choice the settings panel offers, such as a track.
typedef VideoChoice = (String id, String label);

/// Speed, picture, tracks and playback options.
class VideoSettingsPanel extends StatelessWidget {
  const VideoSettingsPanel({
    super.key,
    required this.onClose,
    required this.rate,
    required this.onRate,
    required this.fit,
    required this.onFit,
    required this.aspect,
    required this.onAspect,
    required this.rotation,
    required this.onRotate,
    required this.zoom,
    required this.onZoomIn,
    required this.onZoomOut,
    required this.onZoomReset,
    required this.audioTracks,
    required this.audioTrackId,
    required this.onAudioTrack,
    required this.subtitleTracks,
    required this.subtitleTrackId,
    required this.onSubtitleTrack,
    required this.loopA,
    required this.loopB,
    required this.onLoop,
    required this.autoplay,
    required this.onAutoplay,
    required this.repeat,
    required this.onRepeat,
    required this.shuffle,
    required this.onShuffle,
    required this.hasPlaylist,
    this.info = const [],
  });

  final VoidCallback onClose;
  final double rate;
  final ValueChanged<double> onRate;
  final VideoFit fit;
  final ValueChanged<VideoFit> onFit;
  final double? aspect;
  final ValueChanged<double?> onAspect;
  final int rotation;
  final VoidCallback onRotate;
  final double zoom;
  final VoidCallback onZoomIn;
  final VoidCallback onZoomOut;
  final VoidCallback onZoomReset;
  final List<VideoChoice> audioTracks;
  final String audioTrackId;
  final ValueChanged<String> onAudioTrack;
  final List<VideoChoice> subtitleTracks;
  final String subtitleTrackId;
  final ValueChanged<String> onSubtitleTrack;
  final Duration? loopA;
  final Duration? loopB;
  final VoidCallback onLoop;
  final bool autoplay;
  final ValueChanged<bool> onAutoplay;
  final VideoRepeatMode repeat;
  final ValueChanged<VideoRepeatMode> onRepeat;
  final bool shuffle;
  final ValueChanged<bool> onShuffle;
  final bool hasPlaylist;
  final List<(String, String)> info;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final loopText = switch ((loopA, loopB)) {
      (null, _) => 'Off',
      (final a?, null) => 'From ${formatDuration(a)} · set the end',
      (final a?, final b?) => '${formatDuration(a)} – ${formatDuration(b)}',
    };
    final loopAction = switch ((loopA, loopB)) {
      (null, _) => 'Set start',
      (_, null) => 'Set end',
      _ => 'Clear',
    };
    return VideoPanelFrame(
      title: 'Settings',
      onClose: onClose,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 24),
        children: [
          _Section(
            title: 'Playback speed',
            trailing: formatRate(rate),
            child: _Chips<double>(
              values: kVideoSpeeds,
              selected: kVideoSpeeds
                  .where((s) => (s - rate).abs() < 0.01)
                  .firstOrNull,
              label: (s) => s == 1.0 ? 'Normal' : formatRate(s),
              onSelected: onRate,
            ),
          ),
          _Section(
            title: 'Picture',
            child: _Chips<VideoFit>(
              values: VideoFit.values,
              selected: fit,
              label: (f) => f.label,
              onSelected: onFit,
            ),
          ),
          _Section(
            title: 'Aspect ratio',
            child: _Chips<double?>(
              values: [for (final a in kVideoAspects) a.$1],
              selected: aspect,
              label: (v) => kVideoAspects.firstWhere((a) => a.$1 == v).$2,
              onSelected: onAspect,
            ),
          ),
          _Section(
            title: 'Zoom & rotation',
            child: Wrap(
              spacing: 6,
              runSpacing: 6,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                IconButton.outlined(
                  icon: const PyxisIcon('zoom-out', size: 16),
                  tooltip: 'Zoom out (−)',
                  onPressed: zoom > 1.0 ? onZoomOut : null,
                ),
                SizedBox(
                  width: 52,
                  child: Text(
                    '${(zoom * 100).round()}%',
                    textAlign: TextAlign.center,
                    style: const TextStyle(
                      fontFeatures: [FontFeature.tabularFigures()],
                    ),
                  ),
                ),
                IconButton.outlined(
                  icon: const PyxisIcon('zoom-in', size: 16),
                  tooltip: 'Zoom in (+)',
                  onPressed: onZoomIn,
                ),
                TextButton(
                  onPressed: zoom > 1.0 ? onZoomReset : null,
                  child: const Text('Reset'),
                ),
                OutlinedButton.icon(
                  onPressed: onRotate,
                  icon: const PyxisIcon('rotate-cw-square', size: 16),
                  label: Text('Rotate · $rotation°'),
                ),
              ],
            ),
          ),
          if (audioTracks.length > 1)
            _Section(
              title: 'Audio track',
              child: _Chips<String>(
                values: ['auto', for (final t in audioTracks) t.$1],
                selected: audioTracks.any((t) => t.$1 == audioTrackId)
                    ? audioTrackId
                    : 'auto',
                label: (id) => id == 'auto'
                    ? 'Auto'
                    : audioTracks.firstWhere((t) => t.$1 == id).$2,
                onSelected: onAudioTrack,
              ),
            ),
          if (subtitleTracks.isNotEmpty)
            _Section(
              title: 'Subtitles',
              child: _Chips<String>(
                values: ['no', 'auto', for (final t in subtitleTracks) t.$1],
                selected:
                    subtitleTrackId == 'no' ||
                        subtitleTracks.any((t) => t.$1 == subtitleTrackId)
                    ? subtitleTrackId
                    : 'auto',
                label: (id) => switch (id) {
                  'no' => 'Off',
                  'auto' => 'Auto',
                  _ => subtitleTracks.firstWhere((t) => t.$1 == id).$2,
                },
                onSelected: onSubtitleTrack,
              ),
            ),
          _Section(
            title: 'A-B loop',
            trailing: loopText,
            child: Align(
              alignment: Alignment.centerLeft,
              child: OutlinedButton(
                onPressed: onLoop,
                child: Text('$loopAction (A)'),
              ),
            ),
          ),
          if (hasPlaylist) ...[
            _Section(
              title: 'Repeat',
              child: _Chips<VideoRepeatMode>(
                values: VideoRepeatMode.values,
                selected: repeat,
                label: (m) => switch (m) {
                  VideoRepeatMode.off => 'Off',
                  VideoRepeatMode.all => 'All',
                  VideoRepeatMode.one => 'This video',
                },
                onSelected: onRepeat,
              ),
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Shuffle'),
              value: shuffle,
              onChanged: onShuffle,
            ),
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Autoplay next video'),
              value: autoplay,
              onChanged: onAutoplay,
            ),
          ] else
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('Loop this video'),
              value: repeat == VideoRepeatMode.one,
              onChanged: (on) =>
                  onRepeat(on ? VideoRepeatMode.one : VideoRepeatMode.off),
            ),
          if (info.isNotEmpty) ...[
            const SizedBox(height: 8),
            Divider(color: p.line),
            for (final (k, v) in info)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 3),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        k,
                        style: TextStyle(fontSize: 12, color: p.muted),
                      ),
                    ),
                    Text(v, style: const TextStyle(fontSize: 12)),
                  ],
                ),
              ),
          ],
        ],
      ),
    );
  }
}

class _Section extends StatelessWidget {
  const _Section({required this.title, required this.child, this.trailing});

  final String title;
  final String? trailing;
  final Widget child;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return Padding(
      padding: const EdgeInsets.only(bottom: 18),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  title,
                  style: TextStyle(
                    fontSize: 12,
                    fontWeight: FontWeight.w600,
                    color: p.muted,
                    letterSpacing: 0.3,
                  ),
                ),
              ),
              if (trailing != null)
                Text(trailing!, style: const TextStyle(fontSize: 12)),
            ],
          ),
          const SizedBox(height: 8),
          child,
        ],
      ),
    );
  }
}

class _Chips<T> extends StatelessWidget {
  const _Chips({
    required this.values,
    required this.selected,
    required this.label,
    required this.onSelected,
  });

  final List<T> values;
  final T? selected;
  final String Function(T value) label;
  final ValueChanged<T> onSelected;

  @override
  Widget build(BuildContext context) {
    return Wrap(
      spacing: 6,
      runSpacing: 6,
      children: [
        for (final v in values)
          ChoiceChip(
            label: Text(label(v)),
            selected: v == selected,
            showCheckmark: false,
            onSelected: (_) => onSelected(v),
          ),
      ],
    );
  }
}

/// Keyboard shortcut reference.
class VideoShortcutsPanel extends StatelessWidget {
  const VideoShortcutsPanel({super.key, required this.onClose});

  final VoidCallback onClose;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return VideoPanelFrame(
      title: 'Keyboard shortcuts',
      onClose: onClose,
      child: ListView(
        padding: const EdgeInsets.fromLTRB(16, 8, 16, 24),
        children: [
          for (final (keys, action) in kVideoShortcuts)
            Padding(
              padding: const EdgeInsets.symmetric(vertical: 5),
              child: Row(
                children: [
                  Expanded(
                    child: Text(action, style: const TextStyle(fontSize: 13)),
                  ),
                  Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 3,
                    ),
                    decoration: BoxDecoration(
                      color: p.panel2,
                      borderRadius: BorderRadius.circular(5),
                      border: Border.all(color: p.line),
                    ),
                    child: Text(
                      keys,
                      style: const TextStyle(
                        fontSize: 12,
                        fontFamily: 'monospace',
                      ),
                    ),
                  ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

/// "Up next" card shown when a video ends with autoplay on, counting down to
/// the next one.
class VideoUpNextCard extends StatelessWidget {
  const VideoUpNextCard({
    super.key,
    required this.entry,
    required this.media,
    required this.thumbVersion,
    required this.secondsLeft,
    required this.totalSeconds,
    required this.onPlayNow,
    required this.onCancel,
  });

  final FfiEntryInfo entry;
  final MediaSession? media;
  final int thumbVersion;
  final int secondsLeft;
  final int totalSeconds;
  final VoidCallback onPlayNow;
  final VoidCallback onCancel;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final m = media;
    return Material(
      color: p.panel.withValues(alpha: 0.96),
      borderRadius: BorderRadius.circular(14),
      elevation: 10,
      child: Container(
        width: 320,
        padding: const EdgeInsets.all(12),
        decoration: BoxDecoration(
          borderRadius: BorderRadius.circular(14),
          border: Border.all(color: p.line),
        ),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                ClipRRect(
                  borderRadius: BorderRadius.circular(8),
                  child: Container(
                    width: 112,
                    height: 63,
                    color: Colors.black,
                    child: m == null
                        ? null
                        : Image(
                            image: m.thumbnailProvider(
                              entry.id,
                              cacheBuster: thumbVersion,
                            ),
                            fit: BoxFit.cover,
                            errorBuilder: (_, _, _) => const SizedBox.shrink(),
                          ),
                  ),
                ),
                const SizedBox(width: 12),
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        'Up next in $secondsLeft',
                        style: TextStyle(fontSize: 12, color: p.muted),
                      ),
                      const SizedBox(height: 2),
                      Text(
                        entry.name.split('/').last,
                        maxLines: 2,
                        overflow: TextOverflow.ellipsis,
                        style: const TextStyle(
                          fontSize: 14,
                          fontWeight: FontWeight.w600,
                        ),
                      ),
                    ],
                  ),
                ),
              ],
            ),
            const SizedBox(height: 10),
            ClipRRect(
              borderRadius: BorderRadius.circular(2),
              child: TweenAnimationBuilder<double>(
                tween: Tween(
                  begin: 1 - (secondsLeft + 1) / totalSeconds,
                  end: 1 - secondsLeft / totalSeconds,
                ),
                duration: const Duration(seconds: 1),
                builder: (context, v, _) => LinearProgressIndicator(
                  value: v.clamp(0.0, 1.0),
                  minHeight: 3,
                ),
              ),
            ),
            const SizedBox(height: 10),
            Row(
              children: [
                Expanded(
                  child: OutlinedButton(
                    onPressed: onCancel,
                    child: const Text('Cancel'),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: FilledButton(
                    onPressed: onPlayNow,
                    child: const Text('Play now'),
                  ),
                ),
              ],
            ),
          ],
        ),
      ),
    );
  }
}
