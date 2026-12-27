import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/format.dart';
import 'package:pyxis/core/theme.dart';
import 'package:pyxis/features/auth/app_controller.dart';
import 'package:pyxis/media/audio_controller.dart';
import 'package:pyxis/tv/tv_theme.dart';

/// Full-screen 10-foot "Now Playing" TV audio player wired to
/// `app.audio` ([PyxisAudioController]).
class TvAudioPlayerScreen extends StatefulWidget {
  const TvAudioPlayerScreen({
    super.key,
    required this.app,
  });

  final PyxisAppController app;

  @override
  State<TvAudioPlayerScreen> createState() => _TvAudioPlayerScreenState();
}

class _TvAudioPlayerScreenState extends State<TvAudioPlayerScreen> {
  bool _popped = false;

  PyxisAudioController get _audio => widget.app.audio;

  @override
  void initState() {
    super.initState();
    widget.app.addListener(_onAppStateChanged);
  }

  @override
  void dispose() {
    widget.app.removeListener(_onAppStateChanged);
    super.dispose();
  }

  void _onAppStateChanged() {
    if (widget.app.screen != AppScreen.vault && mounted && !_popped) {
      _popped = true;
      if (Navigator.of(context).canPop()) {
        Navigator.of(context).pop();
      }
    }
  }

  void _exit() {
    if (_popped) return;
    _popped = true;
    Navigator.of(context).pop();
  }

  String _baseName(String path) {
    final idx = path.lastIndexOf('/');
    return idx >= 0 ? path.substring(idx + 1) : path;
  }

  String _folderOf(String path) {
    final idx = path.lastIndexOf('/');
    return idx > 0 ? path.substring(0, idx) : 'Vault root';
  }

  String _repeatLabel(AudioRepeatMode mode) => switch (mode) {
    AudioRepeatMode.off => 'Repeat: Off',
    AudioRepeatMode.all => 'Repeat: All',
    AudioRepeatMode.one => 'Repeat: One',
  };

  KeyEventResult _handleKeyEvent(FocusNode node, KeyEvent event) {
    if (event is! KeyDownEvent) return KeyEventResult.ignored;
    final key = event.logicalKey;
    if (isTvBackKey(key)) {
      _exit();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaPlayPause) {
      unawaited(_audio.togglePlayPause());
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaTrackNext) {
      unawaited(_audio.next());
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaTrackPrevious) {
      unawaited(_audio.previous());
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaStop) {
      unawaited(_audio.stop());
      _exit();
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaRewind) {
      unawaited(_audio.seek(_audio.position - const Duration(seconds: 10)));
      return KeyEventResult.handled;
    }
    if (key == LogicalKeyboardKey.mediaFastForward) {
      unawaited(_audio.seek(_audio.position + const Duration(seconds: 10)));
      return KeyEventResult.handled;
    }
    return KeyEventResult.ignored;
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    return ListenableBuilder(
      listenable: _audio,
      builder: (context, _) {
        final track = _audio.currentTrack;
        final queue = _audio.queue;

        return PopScope(
          canPop: false,
          onPopInvokedWithResult: (didPop, _) {
            if (!didPop) _exit();
          },
          child: Focus(
            canRequestFocus: false,
            skipTraversal: true,
            onKeyEvent: _handleKeyEvent,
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
                      onPressed: _exit,
                    ),
                    const SizedBox(width: 16),
                    Text(
                      'Now Playing',
                      style: TextStyle(
                        color: p.text,
                        fontSize: 26,
                        fontWeight: FontWeight.w700,
                      ),
                    ),
                    const Spacer(),
                    TvBadge(
                      label: 'In-Memory Audio',
                      color: p.panel2,
                      textColor: p.muted,
                    ),
                  ],
                ),
                const SizedBox(height: 24),
                Expanded(
                  child: Row(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Expanded(
                        flex: 5,
                        child: Container(
                          padding: const EdgeInsets.all(28),
                          decoration: BoxDecoration(
                            color: p.panel,
                            borderRadius: BorderRadius.circular(16),
                            border: Border.all(color: p.line),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Row(
                                children: [
                                  Container(
                                    width: 112,
                                    height: 112,
                                    decoration: BoxDecoration(
                                      color: p.panel2,
                                      borderRadius: BorderRadius.circular(16),
                                      border: Border.all(color: p.line),
                                    ),
                                    alignment: Alignment.center,
                                    child: PyxisIcon(
                                      'music',
                                      size: 48,
                                      color: p.accent,
                                    ),
                                  ),
                                  const SizedBox(width: 22),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: [
                                        Text(
                                          track == null
                                              ? 'Nothing playing'
                                              : _baseName(track.name),
                                          maxLines: 2,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            color: p.text,
                                            fontSize: 26,
                                            fontWeight: FontWeight.w700,
                                          ),
                                        ),
                                        const SizedBox(height: 6),
                                        Text(
                                          track == null
                                              ? ''
                                              : _folderOf(track.name),
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: TextStyle(
                                            color: p.muted,
                                            fontSize: 15,
                                          ),
                                        ),
                                        const SizedBox(height: 10),
                                        TvBadge(
                                          label: _audio.isPlaying
                                              ? 'Playing'
                                              : 'Paused',
                                          color: _audio.isPlaying
                                              ? p.accent.withValues(alpha: 0.18)
                                              : p.panel2,
                                          textColor: _audio.isPlaying
                                              ? p.accent
                                              : p.muted,
                                        ),
                                      ],
                                    ),
                                  ),
                                ],
                              ),
                              const SizedBox(height: 28),
                              ValueListenableBuilder<Duration>(
                                valueListenable: _audio.positionNotifier,
                                builder: (_, pos, _) {
                                  final dur = _audio.duration;
                                  final frac = dur.inMilliseconds > 0
                                      ? (pos.inMilliseconds /
                                                dur.inMilliseconds)
                                            .clamp(0.0, 1.0)
                                      : 0.0;
                                  return Column(
                                    children: [
                                      ClipRRect(
                                        borderRadius: BorderRadius.circular(4),
                                        child: LinearProgressIndicator(
                                          value: frac,
                                          minHeight: 8,
                                          color: p.accent,
                                          backgroundColor: p.panel2,
                                        ),
                                      ),
                                      const SizedBox(height: 8),
                                      Row(
                                        mainAxisAlignment:
                                            MainAxisAlignment.spaceBetween,
                                        children: [
                                          Text(
                                            formatDuration(pos),
                                            style: TextStyle(
                                              color: p.text,
                                              fontSize: 14,
                                            ),
                                          ),
                                          Text(
                                            formatDuration(dur),
                                            style: TextStyle(
                                              color: p.muted,
                                              fontSize: 14,
                                            ),
                                          ),
                                        ],
                                      ),
                                    ],
                                  );
                                },
                              ),
                              const Spacer(),
                              Wrap(
                                spacing: 12,
                                runSpacing: 12,
                                children: [
                                  TvActionButton(
                                    label: 'Previous',
                                    icon: 'skip-back',
                                    onPressed: _audio.hasPrevious
                                        ? () => unawaited(_audio.previous())
                                        : null,
                                  ),
                                  TvActionButton(
                                    label: _audio.isPlaying ? 'Pause' : 'Play',
                                    icon: _audio.isPlaying ? 'pause' : 'play',
                                    variant: TvActionVariant.primary,
                                    autofocus: true,
                                    onPressed: _audio.isActive
                                        ? () =>
                                              unawaited(_audio.togglePlayPause())
                                        : null,
                                  ),
                                  TvActionButton(
                                    label: 'Next',
                                    icon: 'skip-forward',
                                    onPressed: _audio.hasNext
                                        ? () => unawaited(_audio.next())
                                        : null,
                                  ),
                                ],
                              ),
                              const SizedBox(height: 14),
                              Wrap(
                                spacing: 10,
                                runSpacing: 10,
                                children: [
                                  TvActionButton(
                                    label: _audio.shuffle
                                        ? 'Shuffle: On'
                                        : 'Shuffle: Off',
                                    icon: 'shuffle',
                                    compact: true,
                                    selected: _audio.shuffle,
                                    onPressed: _audio.toggleShuffle,
                                  ),
                                  TvActionButton(
                                    label: _repeatLabel(_audio.repeatMode),
                                    icon: _audio.repeatMode ==
                                            AudioRepeatMode.one
                                        ? 'repeat-1'
                                        : 'repeat',
                                    compact: true,
                                    selected:
                                        _audio.repeatMode != AudioRepeatMode.off,
                                    onPressed: _audio.cycleRepeatMode,
                                  ),
                                  TvActionButton(
                                    label: 'Speed: ${_audio.speed}x',
                                    icon: 'gauge',
                                    compact: true,
                                    onPressed: () =>
                                        unawaited(_audio.cycleSpeed()),
                                  ),
                                ],
                              ),
                            ],
                          ),
                        ),
                      ),
                      const SizedBox(width: 24),
                      Expanded(
                        flex: 4,
                        child: Container(
                          padding: const EdgeInsets.all(20),
                          decoration: BoxDecoration(
                            color: p.panel,
                            borderRadius: BorderRadius.circular(16),
                            border: Border.all(color: p.line),
                          ),
                          child: Column(
                            crossAxisAlignment: CrossAxisAlignment.start,
                            children: [
                              Text(
                                'Queue (${queue.length})',
                                style: TextStyle(
                                  color: p.text,
                                  fontSize: 20,
                                  fontWeight: FontWeight.w700,
                                ),
                              ),
                              const SizedBox(height: 12),
                              Expanded(
                                child: queue.isEmpty
                                    ? Center(
                                        child: Text(
                                          'Queue is empty.',
                                          style: TextStyle(color: p.muted),
                                        ),
                                      )
                                    : ListView.separated(
                                        itemCount: queue.length,
                                        separatorBuilder: (_, _) =>
                                            const SizedBox(height: 10),
                                        itemBuilder: (context, index) {
                                          final item = queue[index];
                                          final isCurrent =
                                              index == _audio.currentIndex;
                                          return TvFocusableCard(
                                            padding: const EdgeInsets.symmetric(
                                              horizontal: 14,
                                              vertical: 12,
                                            ),
                                            selected: isCurrent,
                                            onActivate: () => unawaited(
                                              _audio.playIndex(index),
                                            ),
                                            child: Row(
                                              children: [
                                                PyxisIcon(
                                                  isCurrent ? 'play' : 'music',
                                                  size: 16,
                                                  color: isCurrent
                                                      ? p.accent
                                                      : p.muted,
                                                ),
                                                const SizedBox(width: 10),
                                                Expanded(
                                                  child: Text(
                                                    _baseName(item.name),
                                                    maxLines: 1,
                                                    overflow:
                                                        TextOverflow.ellipsis,
                                                    style: TextStyle(
                                                      color: p.text,
                                                      fontSize: 15,
                                                      fontWeight: isCurrent
                                                          ? FontWeight.w700
                                                          : FontWeight.w500,
                                                    ),
                                                  ),
                                                ),
                                              ],
                                            ),
                                          );
                                        },
                                      ),
                              ),
                            ],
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
        );
      },
    );
  }
}
