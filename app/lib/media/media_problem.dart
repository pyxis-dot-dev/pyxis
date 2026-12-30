import 'package:flutter/foundation.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/errors.dart';
import 'package:pyxis/platform/pyxis_os.dart';

/// What to show in the place of the picture [name].
String describePictureProblem(Object error, String name) {
  final problem = PyxisUiError.from(error);
  if (problem.code == 'unreachable') return problem.toString();
  // If Rust could not read the file, the format is not why.
  final couldBeRead =
      problem.code == 'unsupported-media' ||
      (error is! FfiError && error is! PyxisUiError);
  if (couldBeRead) {
    final (type, since) = switch (name.toLowerCase().split('.').last) {
      'avif' => ('AVIF', 12),
      'heic' || 'heif' => ('HEIC', 9),
      _ => ('', 0),
    };
    if (type == 'HEIC' && defaultTargetPlatform != TargetPlatform.android) {
      return isPyxisOs
          ? 'Could not display $name. Pyxis can\'t show HEIC pictures on pyxisOS yet.'
          : 'Could not display $name. Pyxis needs FFmpeg to show HEIC pictures on '
                'a computer. Install it, and then start Pyxis again.';
    }
    if (since > 0) {
      return 'Could not display $name. Pyxis can show $type pictures only on '
          'Android $since or later.';
    }
  }
  return 'Could not display $name';
}

/// What to tell the user about a problem code of `videoProblem`: why Rust did
/// not hand a file to the player, or stopped doing so.
String describeMediaProblem(String code, {String kind = 'video'}) => switch (code) {
  'damaged' => 'This $kind failed its integrity check and cannot be played.',
  'unreachable' =>
    'The place where this vault is stored can\'t be reached. Check your '
        'connection and open the $kind again.',
  'unsupported' => 'This file type is not a supported $kind format.',
  'copy-protected' =>
    'This DVD video is copy-protected (CSS). Pyxis cannot play it.',
  'invalid-avi' =>
    'This .avi file has an invalid or unsupported header and cannot be '
        'played safely.',
  'not-media' =>
    'This is not a real $kind: it contains text. It may be a playlist with '
        'links, so Pyxis does not play it.',
  _ => 'Playback reported an error ($code).',
};
