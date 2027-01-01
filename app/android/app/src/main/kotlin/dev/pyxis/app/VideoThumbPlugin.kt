package dev.pyxis.app

// In-memory video thumbnail extraction on Android via MediaMetadataRetriever +
// custom MediaDataSource backed directly by Rust's vault stream over JNI.
//
// Security discipline (LAWS.md — "plaintext never touches disk"):
// - NEVER creates temporary files, cache files, or MediaStore entries; all
//   demuxing, frame decoding, pixel inspection, and JPEG compression happen
//   strictly in RAM.
// - Never logs filenames, paths, URIs, or exception details.
// - Checks Rust cancellation before work starts, during MediaDataSource reads,
//   between candidate frames, and before returning bytes.
// - Wipes pixel arrays, discarded candidate JPEGs, and ByteArrayOutputStream
//   buffers; always recycles Bitmaps and releases MediaMetadataRetriever in
//   `finally`.

import android.graphics.Bitmap
import android.media.MediaDataSource
import android.media.MediaMetadataRetriever
import android.os.Build
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.Arrays
import kotlin.math.roundToInt

internal const val VIDEO_THUMB_MAX_SIDE = 320
internal const val VIDEO_THUMB_BLACK_MAX_CHANNEL = 8
internal const val VIDEO_THUMB_BLACK_MIN_BRIGHT_FRACTION = 0.005
internal const val VIDEO_THUMB_JPEG_QUALITY = 82
internal const val VIDEO_THUMB_MAX_JPEG_BYTES = 512 * 1024

private const val FALLBACK_CLOSEST_TIME_US = 2_000_000L
private val JPEG_QUALITIES = intArrayOf(VIDEO_THUMB_JPEG_QUALITY, 68, 55, 40)

/**
 * Computes up to 3 deduplicated candidate frame timestamps in microseconds.
 *
 * When [durationMs] is known (> 0), picks ~10% (clamped to 1s..15s), ~25%
 * (clamped to 2s..30s), and 0s, each bounded within [durationMs]. When
 * duration is unknown (<= 0), probes 1s, 5s, and 0s.
 */
internal fun candidateTimestampsUs(durationMs: Long): List<Long> {
  if (durationMs <= 0L) {
    return listOf(1_000_000L, 5_000_000L, 0L)
  }
  val safeDurationMs = durationMs.coerceAtMost(Long.MAX_VALUE / 1_000L)
  val t1Ms = (safeDurationMs / 10L).coerceIn(1_000L, 15_000L).coerceAtMost(safeDurationMs)
  val t2Ms = (safeDurationMs / 4L).coerceIn(2_000L, 30_000L).coerceAtMost(safeDurationMs)
  val out = ArrayList<Long>(3)
  for (ms in longArrayOf(t1Ms, t2Ms, 0L)) {
    val us = ms * 1_000L
    if (us !in out) out.add(us)
  }
  return out
}

/**
 * Timestamp in microseconds for the single `OPTION_CLOSEST` fallback probe
 * when all sync-frame candidates are near-black or unavailable.
 */
internal fun fallbackTimestampUs(durationMs: Long): Long {
  if (durationMs <= 0L) return FALLBACK_CLOSEST_TIME_US
  val durationUs = durationMs.coerceAtMost(Long.MAX_VALUE / 1_000L) * 1_000L
  return minOf(FALLBACK_CLOSEST_TIME_US, durationUs / 2L)
}

/**
 * True when an ARGB_8888 pixel buffer is a near-black unused frame, matching
 * Rust's `vidthumb::is_nearly_black` thresholds (`channel > 8`, `< 0.5%` bright).
 */
internal fun isNearlyBlackPixels(pixels: IntArray): Boolean {
  if (pixels.isEmpty()) return true
  var bright = 0
  for (argb in pixels) {
    val r = (argb ushr 16) and 0xFF
    val g = (argb ushr 8) and 0xFF
    val b = argb and 0xFF
    if (r > VIDEO_THUMB_BLACK_MAX_CHANNEL ||
      g > VIDEO_THUMB_BLACK_MAX_CHANNEL ||
      b > VIDEO_THUMB_BLACK_MAX_CHANNEL
    ) {
      bright++
    }
  }
  return (bright.toDouble() / pixels.size.toDouble()) < VIDEO_THUMB_BLACK_MIN_BRIGHT_FRACTION
}

/**
 * Computes aspect-preserving dimensions that fit inside [maxSide] x [maxSide]
 * without upscaling. Returns `(0, 0)` on invalid non-positive inputs.
 */
internal fun scaledDimensions(width: Int, height: Int, maxSide: Int): Pair<Int, Int> {
  if (width <= 0 || height <= 0 || maxSide <= 0) return Pair(0, 0)
  if (width <= maxSide && height <= maxSide) return Pair(width, height)
  return if (width >= height) {
    val scaledHeight = (height.toDouble() * maxSide.toDouble() / width.toDouble())
      .roundToInt()
      .coerceIn(1, maxSide)
    Pair(maxSide, scaledHeight)
  } else {
    val scaledWidth = (width.toDouble() * maxSide.toDouble() / height.toDouble())
      .roundToInt()
      .coerceIn(1, maxSide)
    Pair(scaledWidth, maxSide)
  }
}

/**
 * In-memory [MediaDataSource] streaming decrypted video ranges directly from
 * Rust over JNI without ever staging bytes on disk.
 */
internal class VaultMediaDataSource(
  private val handle: Long,
  private val totalSize: Long,
  private val readAtFn: (Long, Long, ByteArray, Int, Int) -> Int = PyxisBridge::nativeReadVideoThumb,
  private val isCancelledFn: (Long) -> Boolean = PyxisBridge::nativeIsVideoThumbCancelled,
) : MediaDataSource() {
  override fun getSize(): Long = totalSize

  override fun readAt(position: Long, buffer: ByteArray, offset: Int, size: Int): Int {
    if (size == 0) return 0
    if (position < 0L || offset < 0 || size < 0 || offset > buffer.size || size > buffer.size - offset) {
      throw IOException()
    }
    if (isCancelledFn(handle)) {
      throw IOException()
    }
    if (position >= totalSize) return -1
    val toRead = minOf(size.toLong(), totalSize - position).toInt()
    if (toRead <= 0) return -1
    val read = readAtFn(handle, position, buffer, offset, toRead)
    if (isCancelledFn(handle)) {
      if (read > 0) {
        Arrays.fill(buffer, offset, minOf(offset + read, buffer.size), 0)
      }
      throw IOException()
    }
    return when {
      read > toRead -> throw IOException()
      read > 0 -> read
      read == 0 || read == -1 -> -1
      else -> throw IOException()
    }
  }

  override fun close() {
    // Rust owns and closes the underlying vault stream handle.
  }
}

/**
 * [ByteArrayOutputStream] that zeroes its backing buffer on [wipe] so
 * intermediate plaintext JPEG bytes are not left in heap memory.
 */
private class WipingByteArrayOutputStream(initialCapacity: Int = 16 * 1024) :
  ByteArrayOutputStream(initialCapacity) {
  fun wipe() {
    Arrays.fill(buf, 0)
    reset()
  }
}

class VideoThumbPlugin {
  /**
   * Extracts a non-black JPEG thumbnail (max 320px longest side, <= 512 KiB)
   * from an encrypted vault video stream identified by [streamHandle] and [size].
   *
   * Returns `null` if cancelled, unsupported, unreadable, or all sampled frames
   * are near-black.
   */
  fun extractVideoThumb(streamHandle: Long, size: Long): ByteArray? {
    if (size <= 0L) return null
    if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) return null

    val retriever = MediaMetadataRetriever()
    var bestJpeg: ByteArray? = null
    try {
      val dataSource = VaultMediaDataSource(streamHandle, size)
      retriever.setDataSource(dataSource)

      if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) return null

      val durationMs = try {
        retriever.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull() ?: 0L
      } catch (_: Throwable) {
        0L
      }

      val candidates = candidateTimestampsUs(durationMs)
      for (timeUs in candidates) {
        if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) {
          bestJpeg?.let { Arrays.fill(it, 0) }
          bestJpeg = null
          return null
        }

        val candidateJpeg = extractCandidateJpeg(
          retriever = retriever,
          streamHandle = streamHandle,
          timeUs = timeUs,
          option = MediaMetadataRetriever.OPTION_CLOSEST_SYNC,
        ) ?: continue

        val currentBest = bestJpeg
        if (currentBest == null || candidateJpeg.size > currentBest.size) {
          currentBest?.let { Arrays.fill(it, 0) }
          bestJpeg = candidateJpeg
        } else {
          Arrays.fill(candidateJpeg, 0)
        }
      }

      if (bestJpeg == null && !PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) {
        val fallbackTimeUs = fallbackTimestampUs(durationMs)
        bestJpeg = extractCandidateJpeg(
          retriever = retriever,
          streamHandle = streamHandle,
          timeUs = fallbackTimeUs,
          option = MediaMetadataRetriever.OPTION_CLOSEST,
        )
      }

      if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) {
        bestJpeg?.let { Arrays.fill(it, 0) }
        bestJpeg = null
        return null
      }

      val result = bestJpeg
      bestJpeg = null
      return result
    } catch (_: Throwable) {
      bestJpeg?.let { Arrays.fill(it, 0) }
      bestJpeg = null
      return null
    } finally {
      bestJpeg?.let { Arrays.fill(it, 0) }
      try {
        retriever.release()
      } catch (_: Throwable) {
        // Best effort release.
      }
    }
  }

  private fun extractCandidateJpeg(
    retriever: MediaMetadataRetriever,
    streamHandle: Long,
    timeUs: Long,
    option: Int,
  ): ByteArray? {
    val bitmap = try {
      extractScaledFrame(retriever, timeUs, option)
    } catch (_: Throwable) {
      null
    } ?: return null

    try {
      if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) return null
      if (isNearlyBlack(bitmap)) return null
      if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) return null

      val jpeg = compressJpeg(bitmap) ?: return null
      if (PyxisBridge.nativeIsVideoThumbCancelled(streamHandle)) {
        Arrays.fill(jpeg, 0)
        return null
      }
      return jpeg
    } finally {
      if (!bitmap.isRecycled) {
        bitmap.recycle()
      }
    }
  }

  private fun extractScaledFrame(
    retriever: MediaMetadataRetriever,
    timeUs: Long,
    option: Int,
  ): Bitmap? {
    val raw = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
      retriever.getScaledFrameAtTime(timeUs, option, VIDEO_THUMB_MAX_SIDE, VIDEO_THUMB_MAX_SIDE)
    } else {
      retriever.getFrameAtTime(timeUs, option)
    } ?: return null

    var current = raw
    try {
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
        current.config == Bitmap.Config.HARDWARE
      ) {
        val software = current.copy(Bitmap.Config.ARGB_8888, false)
        current.recycle()
        if (software == null) return null
        current = software
      }

      val w = current.width
      val h = current.height
      if (w <= 0 || h <= 0) {
        current.recycle()
        return null
      }
      if (w <= VIDEO_THUMB_MAX_SIDE && h <= VIDEO_THUMB_MAX_SIDE) {
        return current
      }

      val (targetW, targetH) = scaledDimensions(w, h, VIDEO_THUMB_MAX_SIDE)
      if (targetW <= 0 || targetH <= 0) {
        current.recycle()
        return null
      }
      val scaled = Bitmap.createScaledBitmap(current, targetW, targetH, true)
      if (scaled !== current) {
        current.recycle()
      }
      return scaled
    } catch (t: Throwable) {
      if (!current.isRecycled) {
        current.recycle()
      }
      throw t
    }
  }

  private fun isNearlyBlack(bitmap: Bitmap): Boolean {
    val width = bitmap.width
    val height = bitmap.height
    if (width <= 0 || height <= 0) return true
    val total = width.toLong() * height.toLong()
    if (total > VIDEO_THUMB_MAX_SIDE.toLong() * VIDEO_THUMB_MAX_SIDE.toLong()) return true
    val pixels = IntArray(total.toInt())
    return try {
      bitmap.getPixels(pixels, 0, width, 0, 0, width, height)
      isNearlyBlackPixels(pixels)
    } finally {
      pixels.fill(0)
    }
  }

  private fun compressJpeg(bitmap: Bitmap): ByteArray? {
    val baos = WipingByteArrayOutputStream()
    try {
      for (quality in JPEG_QUALITIES) {
        baos.wipe()
        if (!bitmap.compress(Bitmap.CompressFormat.JPEG, quality, baos)) {
          return null
        }
        val size = baos.size()
        if (size in 1..VIDEO_THUMB_MAX_JPEG_BYTES) {
          return baos.toByteArray()
        }
      }
      return null
    } finally {
      baos.wipe()
    }
  }
}
