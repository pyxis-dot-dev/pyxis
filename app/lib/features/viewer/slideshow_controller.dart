import 'dart:async';
import 'dart:math';

import 'package:flutter/foundation.dart';

/// Standard slideshow interval options in seconds (matching `ui/slideshow.js`).
const List<int> kSlideshowIntervalsSec = [2, 3, 5, 10, 15, 30];

/// Manages slideshow ordering, shuffle without immediate repeat, loop, and
/// timed advancement inside [PhotoViewerScreen].
class SlideshowController extends ChangeNotifier {
  SlideshowController({
    required int itemCount,
    int initialIndex = 0,
    this.onPlayingChanged,
    Random? random,
  }) : _itemCount = itemCount,
       _random = random ?? Random() {
    _rebuildOrder(startAt: initialIndex.clamp(0, max(0, itemCount - 1)));
  }

  final void Function(bool playing)? onPlayingChanged;
  final Random _random;

  int _itemCount;
  List<int> _order = const [];
  int _cursor = 0;
  bool _playing = false;
  bool _shuffle = false;
  bool _loop = true;
  int _intervalSec = 5;
  Timer? _timer;

  int get itemCount => _itemCount;
  bool get isPlaying => _playing;
  bool get shuffle => _shuffle;
  bool get loop => _loop;
  int get intervalSec => _intervalSec;
  int get currentIndex => _order.isEmpty ? 0 : _order[_cursor];

  void _rebuildOrder({required int startAt}) {
    if (_itemCount <= 0) {
      _order = const [];
      _cursor = 0;
      return;
    }
    if (!_shuffle) {
      _order = List<int>.generate(_itemCount, (i) => i);
      _cursor = startAt.clamp(0, _itemCount - 1);
      return;
    }
    final rest = [
      for (var i = 0; i < _itemCount; i++)
        if (i != startAt) i,
    ];
    for (var i = rest.length - 1; i > 0; i--) {
      final j = _random.nextInt(i + 1);
      final tmp = rest[i];
      rest[i] = rest[j];
      rest[j] = tmp;
    }
    _order = [startAt, ...rest];
    _cursor = 0;
  }

  void updateItemCount(int count, {int? keepIndex}) {
    _itemCount = count;
    _rebuildOrder(startAt: keepIndex ?? currentIndex);
    if (_itemCount <= 1 && _playing) pause();
    notifyListeners();
  }

  void jumpTo(int index) {
    if (_order.isEmpty) return;
    final pos = _order.indexOf(index);
    if (pos >= 0) {
      _cursor = pos;
      notifyListeners();
    }
  }

  bool next() {
    if (_order.isEmpty) return false;
    if (_cursor + 1 < _order.length) {
      _cursor++;
      notifyListeners();
      return true;
    }
    if (!_loop) {
      pause();
      return false;
    }
    if (_shuffle && _order.length > 1) {
      final prevLast = _order.last;
      _rebuildOrder(startAt: prevLast);
      // Advance off prevLast so we never show the same slide twice in a row.
      if (_order.length > 1) {
        _order.removeAt(0);
        _order.add(prevLast);
      }
      _cursor = 0;
    } else {
      _cursor = 0;
    }
    notifyListeners();
    return true;
  }

  bool previous() {
    if (_order.isEmpty) return false;
    if (_cursor > 0) {
      _cursor--;
      notifyListeners();
      return true;
    }
    if (_loop) {
      _cursor = _order.length - 1;
      notifyListeners();
      return true;
    }
    return false;
  }

  void play() {
    if (_playing || _itemCount <= 1) return;
    _playing = true;
    _startTimer();
    onPlayingChanged?.call(true);
    notifyListeners();
  }

  void pause() {
    if (!_playing) return;
    _playing = false;
    _timer?.cancel();
    _timer = null;
    onPlayingChanged?.call(false);
    notifyListeners();
  }

  void togglePlay() => _playing ? pause() : play();

  void setIntervalSec(int seconds) {
    if (!kSlideshowIntervalsSec.contains(seconds)) return;
    _intervalSec = seconds;
    if (_playing) _startTimer();
    notifyListeners();
  }

  void toggleShuffle() {
    final cur = currentIndex;
    _shuffle = !_shuffle;
    _rebuildOrder(startAt: cur);
    notifyListeners();
  }

  void toggleLoop() {
    _loop = !_loop;
    notifyListeners();
  }

  void _startTimer() {
    _timer?.cancel();
    _timer = Timer.periodic(Duration(seconds: _intervalSec), (_) => next());
  }

  @override
  void dispose() {
    _timer?.cancel();
    if (_playing) onPlayingChanged?.call(false);
    super.dispose();
  }
}
