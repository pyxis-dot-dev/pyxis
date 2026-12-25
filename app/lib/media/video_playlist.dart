import 'dart:math';

/// Repeat mode for the video player's playlist.
enum VideoRepeatMode { off, all, one }

/// Play order for the video player's playlist, kept as indices into the
/// caller's list so it never copies or holds entry names itself.
///
/// Shuffle builds one random permutation that starts at the current item, so
/// Next and Previous walk the same shuffled order back and forth instead of
/// re-rolling on every press.
class VideoPlaylist {
  VideoPlaylist({required this.length, int initialIndex = 0, Random? random})
    : assert(length > 0),
      _rng = random ?? Random(),
      _index = initialIndex.clamp(0, length - 1) {
    _order = List<int>.generate(length, (i) => i);
  }

  final int length;
  final Random _rng;
  int _index;
  bool _shuffle = false;
  VideoRepeatMode _repeat = VideoRepeatMode.off;
  late List<int> _order;

  int get index => _index;
  bool get shuffle => _shuffle;
  VideoRepeatMode get repeat => _repeat;

  /// The order items will play in, starting from the first.
  List<int> get order => List.unmodifiable(_order);

  int get _orderPos => _order.indexOf(_index);

  /// Index Next would move to, or `null` at the end without repeat-all.
  int? get nextIndex {
    if (length < 2) return null;
    final pos = _orderPos + 1;
    if (pos < length) return _order[pos];
    return _repeat == VideoRepeatMode.all ? _order.first : null;
  }

  /// Index Previous would move to, or `null` at the start without repeat-all.
  int? get previousIndex {
    if (length < 2) return null;
    final pos = _orderPos - 1;
    if (pos >= 0) return _order[pos];
    return _repeat == VideoRepeatMode.all ? _order.last : null;
  }

  /// Index to play when the current item finishes on its own: the same item
  /// for repeat-one, otherwise [nextIndex].
  int? get indexAfterCompletion =>
      _repeat == VideoRepeatMode.one ? _index : nextIndex;

  void jumpTo(int index) {
    if (index < 0 || index >= length) return;
    _index = index;
  }

  void setShuffle(bool on) {
    _shuffle = on;
    if (!on) {
      _order = List<int>.generate(length, (i) => i);
      return;
    }
    final rest = [
      for (var i = 0; i < length; i++)
        if (i != _index) i,
    ]..shuffle(_rng);
    _order = [_index, ...rest];
  }

  void toggleShuffle() => setShuffle(!_shuffle);

  void setRepeat(VideoRepeatMode mode) => _repeat = mode;

  void cycleRepeat() {
    _repeat = switch (_repeat) {
      VideoRepeatMode.off => VideoRepeatMode.all,
      VideoRepeatMode.all => VideoRepeatMode.one,
      VideoRepeatMode.one => VideoRepeatMode.off,
    };
  }
}
