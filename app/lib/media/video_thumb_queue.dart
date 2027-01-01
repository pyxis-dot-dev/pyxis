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
  final Set<String> _deferred = <String>{};
  int _active = 0;
  int _generation = 0;
  int _pauseCount = 0;

  int get pendingCount => _pending.length;
  int get activeCount => _active;
  int get failedCount => _failed.length;
  bool get isPaused => _pauseCount > 0;

  /// Ref-counted pause: keeps queued IDs in the queue without starting new jobs
  /// until every active pause is balanced by [resume].
  void pause() {
    _pauseCount++;
  }

  /// Releases one [pause] hold and resumes draining queued jobs once the hold
  /// count reaches zero.
  void resume() {
    if (_pauseCount <= 0) return;
    _pauseCount--;
    if (_pauseCount == 0) {
      _pump();
    }
  }

  /// Marks an in-flight [entryId] as deferred (e.g. when the queue paused
  /// before a fallback step started) so it returns to the front of the pending
  /// queue instead of being recorded as failed.
  void defer(String entryId) {
    if (_seen.contains(entryId)) {
      _deferred.add(entryId);
    }
  }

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
  ///
  /// Active ref-counted [pause] holds are intentionally preserved so callers
  /// holding a pause (such as an open video player whose `dispose()` will call
  /// [resume]) remain balanced and newly enqueued IDs stay paused until those
  /// holds release.
  void cancelAll() {
    _generation++;
    _pending.clear();
    _seen.clear();
    _failed.clear();
    _deferred.clear();
  }

  void _pump() {
    if (_pauseCount > 0) return;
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
          _deferred.remove(entryId);
          _failed.remove(entryId);
          onReady?.call(entryId);
        } else if (_deferred.remove(entryId)) {
          _pending.addFirst(entryId);
        } else {
          _failed.add(entryId);
        }
      }
    } catch (_) {
      if (_generation == gen) {
        _deferred.remove(entryId);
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
