import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/media/audio_controller.dart';

String _formatAudioTime(Duration d) {
  final totalSec = d.inSeconds.clamp(0, 359999);
  final hours = totalSec ~/ 3600;
  final mins = (totalSec % 3600) ~/ 60;
  final secs = totalSec % 60;
  final mm = mins.toString().padLeft(hours > 0 ? 2 : 1, '0');
  final ss = secs.toString().padLeft(2, '0');
  return hours > 0 ? '$hours:$mm:$ss' : '$mm:$ss';
}

String _speedLabel(double rate) {
  if ((rate - rate.roundToDouble()).abs() < 0.01) {
    return '${rate.toStringAsFixed(0)}×';
  }
  return '${rate.toStringAsFixed(2).replaceFirst(RegExp(r'0$'), '')}×';
}

String _volumeIconName(double volume) {
  if (volume <= 0.0) return 'volume-x';
  if (volume < 50.0) return 'volume-1';
  return 'volume-2';
}

/// Docked bottom encrypted audio mini-player bar rendered inside `VaultShell`
/// whenever an audio track is active. Tapping the track info opens the
/// expandable Now Playing sheet with queue, shuffle, repeat, and speed controls.
class AudioMiniPlayerBar extends StatelessWidget {
  const AudioMiniPlayerBar({
    super.key,
    required this.audio,
  });

  final PyxisAudioController audio;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: audio,
      builder: (context, _) {
        final track = audio.currentTrack;
        if (track == null) return const SizedBox.shrink();
        final p = PyxisPalette.of(context);
        final title = track.name.split('/').last;
        final durMs = audio.duration.inMilliseconds;

        return Material(
          color: p.panel2,
          elevation: 6,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              // Thin live progress bar along the top edge
              ValueListenableBuilder<Duration>(
                valueListenable: audio.positionNotifier,
                builder: (_, pos, _) {
                  final frac = durMs > 0
                      ? (pos.inMilliseconds / durMs).clamp(0.0, 1.0)
                      : 0.0;
                  return LinearProgressIndicator(
                    value: frac,
                    minHeight: 2.5,
                    backgroundColor: p.line,
                    valueColor: AlwaysStoppedAnimation<Color>(p.accent),
                  );
                },
              ),
              SafeArea(
                top: false,
                child: Padding(
                  padding: const EdgeInsets.symmetric(
                    horizontal: 12,
                    vertical: 6,
                  ),
                  child: Row(
                    children: [
                      // Tappable track metadata -> expands Now Playing sheet
                      Expanded(
                        child: InkWell(
                          borderRadius: BorderRadius.circular(8),
                          onTap: () => showAudioNowPlayingSheet(
                            context,
                            audio: audio,
                          ),
                          child: Padding(
                            padding: const EdgeInsets.symmetric(
                              horizontal: 4,
                              vertical: 4,
                            ),
                            child: Row(
                              children: [
                                Container(
                                  width: 36,
                                  height: 36,
                                  decoration: BoxDecoration(
                                    color: p.accent.withValues(alpha: 0.16),
                                    borderRadius: BorderRadius.circular(8),
                                    border: Border.all(
                                      color: p.accent.withValues(alpha: 0.4),
                                    ),
                                  ),
                                  alignment: Alignment.center,
                                  child: PyxisIcon(
                                    'music',
                                    size: 18,
                                    color: p.accent,
                                  ),
                                ),
                                const SizedBox(width: 10),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      Text(
                                        title,
                                        maxLines: 1,
                                        overflow: TextOverflow.ellipsis,
                                        style: const TextStyle(
                                          fontSize: 13,
                                          fontWeight: FontWeight.w600,
                                        ),
                                      ),
                                      const SizedBox(height: 2),
                                      if (audio.errorMessage != null)
                                        Text(
                                          audio.errorMessage!,
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            fontSize: 11,
                                            color: p.danger,
                                          ),
                                        )
                                      else
                                        ValueListenableBuilder<Duration>(
                                          valueListenable:
                                              audio.positionNotifier,
                                          builder: (_, pos, _) => Text(
                                            '${_formatAudioTime(pos)} / ${_formatAudioTime(audio.duration)}'
                                            '${audio.queue.length > 1 ? ' · ${audio.currentIndex + 1}/${audio.queue.length}' : ''}',
                                            maxLines: 1,
                                            overflow: TextOverflow.ellipsis,
                                            style: TextStyle(
                                              fontSize: 11,
                                              color: p.muted,
                                            ),
                                          ),
                                        ),
                                    ],
                                  ),
                                ),
                              ],
                            ),
                          ),
                        ),
                      ),
                      IconButton(
                        icon: const PyxisIcon('skip-back', size: 18),
                        tooltip: 'Previous track',
                        onPressed: audio.hasPrevious
                            ? () => unawaited(audio.previous())
                            : null,
                      ),
                      IconButton(
                        icon: PyxisIcon(
                          audio.isPlaying ? 'pause' : 'play',
                          size: 20,
                          color: p.accent,
                        ),
                        tooltip: audio.isPlaying ? 'Pause' : 'Play',
                        onPressed: () => unawaited(audio.togglePlayPause()),
                      ),
                      IconButton(
                        icon: const PyxisIcon('skip-forward', size: 18),
                        tooltip: 'Next track',
                        onPressed: audio.hasNext
                            ? () => unawaited(audio.next())
                            : null,
                      ),
                      if (MediaQuery.sizeOf(context).width >= 600)
                        IconButton(
                          icon: PyxisIcon(
                            _volumeIconName(audio.volume),
                            size: 18,
                            color: audio.isMuted ? p.muted : p.text,
                          ),
                          tooltip: audio.isMuted ? 'Unmute' : 'Mute',
                          onPressed: () => unawaited(audio.toggleMute()),
                        ),
                      IconButton(
                        icon: PyxisIcon('x', size: 16, color: p.muted),
                        tooltip: 'Stop audio',
                        onPressed: () => unawaited(audio.stop()),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        );
      },
    );
  }
}

/// Expandable modal sheet showing full scrubber, speed/shuffle/repeat controls,
/// and the interactive encrypted audio queue.
Future<void> showAudioNowPlayingSheet(
  BuildContext context, {
  required PyxisAudioController audio,
}) async {
  await showModalBottomSheet<void>(
    context: context,
    isScrollControlled: true,
    builder: (ctx) => _AudioNowPlayingSheet(audio: audio),
  );
}

class _AudioNowPlayingSheet extends StatefulWidget {
  const _AudioNowPlayingSheet({required this.audio});

  final PyxisAudioController audio;

  @override
  State<_AudioNowPlayingSheet> createState() => _AudioNowPlayingSheetState();
}

class _AudioNowPlayingSheetState extends State<_AudioNowPlayingSheet> {
  double? _dragMs;

  PyxisAudioController get audio => widget.audio;

  @override
  Widget build(BuildContext context) {
    return ListenableBuilder(
      listenable: audio,
      builder: (context, _) {
        final track = audio.currentTrack;
        if (track == null) {
          WidgetsBinding.instance.addPostFrameCallback((_) {
            // The user may have closed the sheet in the meantime.
            if (!context.mounted) return;
            if (ModalRoute.of(context)?.isCurrent ?? false) {
              Navigator.of(context).pop();
            }
          });
          return const SizedBox.shrink();
        }
        final p = PyxisPalette.of(context);
        final title = track.name.split('/').last;
        final durMs = audio.duration.inMilliseconds;
        final repeatLabel = switch (audio.repeatMode) {
          AudioRepeatMode.off => 'Repeat off',
          AudioRepeatMode.all => 'Repeat all',
          AudioRepeatMode.one => 'Repeat one',
        };

        return SafeArea(
          child: ConstrainedBox(
            constraints: BoxConstraints(
              maxHeight: MediaQuery.sizeOf(context).height * 0.78,
            ),
            child: Padding(
              padding: const EdgeInsets.fromLTRB(20, 4, 20, 20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Container(
                        width: 48,
                        height: 48,
                        decoration: BoxDecoration(
                          color: p.accent.withValues(alpha: 0.16),
                          borderRadius: BorderRadius.circular(12),
                          border: Border.all(
                            color: p.accent.withValues(alpha: 0.4),
                          ),
                        ),
                        alignment: Alignment.center,
                        child: PyxisIcon('music', size: 24, color: p.accent),
                      ),
                      const SizedBox(width: 14),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Text(
                              title,
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: const TextStyle(
                                fontSize: 16,
                                fontWeight: FontWeight.w600,
                              ),
                            ),
                            const SizedBox(height: 2),
                            Text(
                              '${track.name} · ${formatSize(track.size.toInt())}',
                              maxLines: 1,
                              overflow: TextOverflow.ellipsis,
                              style: TextStyle(fontSize: 12, color: p.muted),
                            ),
                          ],
                        ),
                      ),
                      IconButton(
                        icon: PyxisIcon('x', size: 18, color: p.muted),
                        tooltip: 'Close',
                        onPressed: () => Navigator.of(context).pop(),
                      ),
                    ],
                  ),
                  const SizedBox(height: 16),
                  // Scrubber
                  ValueListenableBuilder<Duration>(
                    valueListenable: audio.positionNotifier,
                    builder: (_, pos, _) {
                      final maxMs = durMs > 0 ? durMs.toDouble() : 1.0;
                      final valMs = (_dragMs ?? pos.inMilliseconds.toDouble())
                          .clamp(0.0, maxMs);
                      final shownPos = _dragMs != null
                          ? Duration(milliseconds: valMs.round())
                          : pos;
                      return Column(
                        children: [
                          Slider(
                            value: valMs,
                            max: maxMs,
                            onChanged: durMs > 0
                                ? (v) => setState(() => _dragMs = v)
                                : null,
                            onChangeEnd: durMs > 0
                                ? (v) {
                                    setState(() => _dragMs = null);
                                    unawaited(
                                      audio.seek(
                                        Duration(milliseconds: v.round()),
                                      ),
                                    );
                                  }
                                : null,
                          ),
                          Row(
                            mainAxisAlignment: MainAxisAlignment.spaceBetween,
                            children: [
                              Text(
                                _formatAudioTime(shownPos),
                                style: TextStyle(fontSize: 11, color: p.muted),
                              ),
                              Text(
                                _formatAudioTime(audio.duration),
                                style: TextStyle(fontSize: 11, color: p.muted),
                              ),
                            ],
                          ),
                        ],
                      );
                    },
                  ),
                  const SizedBox(height: 8),
                  // Transport & mode controls
                  Row(
                    mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                    children: [
                      IconButton(
                        icon: PyxisIcon(
                          'shuffle',
                          size: 18,
                          color: audio.shuffle ? p.accent : p.muted,
                        ),
                        tooltip: audio.shuffle ? 'Shuffle on' : 'Shuffle off',
                        onPressed: audio.toggleShuffle,
                      ),
                      IconButton(
                        icon: const PyxisIcon('skip-back', size: 22),
                        tooltip: 'Previous',
                        onPressed: audio.hasPrevious
                            ? () => unawaited(audio.previous())
                            : null,
                      ),
                      FilledButton(
                        style: FilledButton.styleFrom(
                          shape: const CircleBorder(),
                          padding: const EdgeInsets.all(14),
                        ),
                        onPressed: () => unawaited(audio.togglePlayPause()),
                        child: PyxisIcon(
                          audio.isPlaying ? 'pause' : 'play',
                          size: 22,
                          color: p.onAccent,
                        ),
                      ),
                      IconButton(
                        icon: const PyxisIcon('skip-forward', size: 22),
                        tooltip: 'Next',
                        onPressed: audio.hasNext
                            ? () => unawaited(audio.next())
                            : null,
                      ),
                      IconButton(
                        icon: Badge(
                          isLabelVisible:
                              audio.repeatMode == AudioRepeatMode.one,
                          label: const Text('1', style: TextStyle(fontSize: 9)),
                          child: PyxisIcon(
                            'repeat',
                            size: 18,
                            color: audio.repeatMode != AudioRepeatMode.off
                                ? p.accent
                                : p.muted,
                          ),
                        ),
                        tooltip: repeatLabel,
                        onPressed: audio.cycleRepeatMode,
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  // Volume & mute control
                  Row(
                    children: [
                      IconButton(
                        icon: PyxisIcon(
                          _volumeIconName(audio.volume),
                          size: 18,
                          color: audio.isMuted ? p.muted : p.text,
                        ),
                        tooltip: audio.isMuted ? 'Unmute' : 'Mute',
                        visualDensity: VisualDensity.compact,
                        onPressed: () => unawaited(audio.toggleMute()),
                      ),
                      Expanded(
                        child: Slider(
                          value: audio.volume.clamp(0.0, 100.0),
                          min: 0.0,
                          max: 100.0,
                          onChanged: (v) => unawaited(audio.setVolume(v)),
                        ),
                      ),
                      SizedBox(
                        width: 38,
                        child: Text(
                          '${audio.volume.round()}%',
                          textAlign: TextAlign.end,
                          style: TextStyle(
                            fontSize: 11,
                            color: p.muted,
                            fontFeatures: const [FontFeature.tabularFigures()],
                          ),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 6),
                  // Speed & Queue header
                  Row(
                    children: [
                      Text(
                        'Queue (${audio.queue.length})',
                        style: TextStyle(
                          fontSize: 12,
                          fontWeight: FontWeight.w600,
                          color: p.muted,
                        ),
                      ),
                      const Spacer(),
                      OutlinedButton(
                        style: OutlinedButton.styleFrom(
                          minimumSize: const Size(0, 30),
                          padding: const EdgeInsets.symmetric(horizontal: 10),
                        ),
                        onPressed: () => unawaited(audio.cycleSpeed()),
                        child: Text(
                          'Speed ${_speedLabel(audio.speed)}',
                          style: const TextStyle(fontSize: 12),
                        ),
                      ),
                    ],
                  ),
                  const SizedBox(height: 8),
                  Flexible(
                    child: ListView.separated(
                      shrinkWrap: true,
                      itemCount: audio.queue.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (_, idx) {
                        final item = audio.queue[idx];
                        final active = idx == audio.currentIndex;
                        return ListTile(
                          dense: true,
                          selected: active,
                          selectedTileColor: p.accent.withValues(alpha: 0.14),
                          leading: PyxisIcon(
                            active ? 'play' : 'music',
                            size: 16,
                            color: active ? p.accent : p.muted,
                          ),
                          title: Text(
                            item.name.split('/').last,
                            maxLines: 1,
                            overflow: TextOverflow.ellipsis,
                            style: TextStyle(
                              fontSize: 13,
                              fontWeight: active
                                  ? FontWeight.w600
                                  : FontWeight.w400,
                            ),
                          ),
                          trailing: Text(
                            formatSize(item.size.toInt()),
                            style: TextStyle(fontSize: 11, color: p.muted),
                          ),
                          onTap: () => unawaited(audio.playIndex(idx)),
                        );
                      },
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
  }
}
