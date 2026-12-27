import 'dart:async';
import 'dart:collection';

/// Bounded-concurrency queue for generating missing video thumbnails without
/// saturating CPU or memory, cancelled immediately on vault lock.
class VideoThumbQueue {
  VideoThumbQueue({
    required this.generator,
    this.maxConcurrent = 1,
    this.onReady,
  });

  /// Generates and persists a thumbnail for [entryId]; returns `true` if a
  /// thumbnail is now available.
  final Future<bool> Function(String entryId) generator;
  final int maxConcurrent;
  final void Function(String entryId)? onReady;

  final Queue<String> _pending = Queue<String>();
  final Set<String> _seen = <String>{};
  final Set<String> _failed = <String>{};
  int _active = 0;
  int _generation = 0;

  int get pendingCount => _pending.length;
  int get activeCount => _active;
  int get failedCount => _failed.length;

  /// Enqueues [entryId] if it has not already been queued/processed in this
  /// unlocked session.
  void enqueue(String entryId) {
    if (!_seen.add(entryId)) return;
    _pending.addLast(entryId);
    _pump();
  }

  /// Forgets previously failed entries so they can be retried (e.g. after a
  /// merge, refresh, or container grow). Succeeded and in-flight entries stay
  /// tracked. Returns the IDs that were cleared for retry.
  List<String> resetFailed() {
    if (_failed.isEmpty) return const [];
    final cleared = _failed.toList(growable: false);
    _seen.removeAll(_failed);
    _failed.clear();
    return cleared;
  }

  /// Cancels all queued work and invalidates any in-flight completions.
  void cancelAll() {
    _generation++;
    _pending.clear();
    _seen.clear();
    _failed.clear();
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
      if (_generation == gen) {
        if (ok) {
          _failed.remove(entryId);
          onReady?.call(entryId);
        } else {
          _failed.add(entryId);
        }
      }
    } catch (_) {
      if (_generation == gen) {
        _failed.add(entryId);
      }
      // Quiet fallback to video icon tile (matches legacy vidthumbs.js).
    } finally {
      _active--;
      if (_generation == gen) {
        _pump();
      }
    }
  }
}
