import 'dart:async';
import 'dart:collection';

/// Bounded-concurrency queue for generating missing video thumbnails without
/// saturating CPU or memory, cancelled immediately on vault lock.
class VideoThumbQueue {
  VideoThumbQueue({
    required this.generator,
    this.maxConcurrent = 2,
    this.onReady,
  });

  /// Generates and persists a thumbnail for [entryId]; returns `true` if a
  /// thumbnail is now available.
  final Future<bool> Function(String entryId) generator;
  final int maxConcurrent;
  final void Function(String entryId)? onReady;

  final Queue<String> _pending = Queue<String>();
  final Set<String> _seen = <String>{};
  int _active = 0;
  int _generation = 0;

  int get pendingCount => _pending.length;
  int get activeCount => _active;

  /// Enqueues [entryId] if it has not already been queued/processed in this
  /// unlocked session.
  void enqueue(String entryId) {
    if (!_seen.add(entryId)) return;
    _pending.addLast(entryId);
    _pump();
  }

  /// Cancels all queued work and invalidates any in-flight completions.
  void cancelAll() {
    _generation++;
    _pending.clear();
    _seen.clear();
  }

  void _pump() {
    while (_active < maxConcurrent && _pending.isNotEmpty) {
      final entryId = _pending.removeFirst();
      final gen = _generation;
      _active++;
      unawaited(_runOne(entryId, gen));
    }
  }

  Future<void> _runOne(String entryId, int gen) async {
    try {
      final ok = await generator(entryId);
      if (ok && _generation == gen) {
        onReady?.call(entryId);
      }
    } catch (_) {
      // Quiet fallback to video icon tile (matches legacy vidthumbs.js).
    } finally {
      _active--;
      if (_generation == gen) {
        _pump();
      }
    }
  }
}
