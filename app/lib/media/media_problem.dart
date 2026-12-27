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
