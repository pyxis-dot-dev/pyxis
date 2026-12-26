import 'package:material_ui/material_ui.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/theme.dart';

/// Stable error codes matching `crates/pyxis-core/src/problem.rs` and `ui/errors.js`.
const Set<String> kPyxisErrorCodes = {
  'wrong-password',
  'not-a-vault',
  'unsupported-version',
  'damaged',
  'disk-full',
  'permission-denied',
  'read-only',
  'not-found',
  'already-exists',
  'vault-locked',
  'locked',
  'vault-changed',
  'busy',
  'cancelled',
  'invalid-input',
  'not-on-this-device',
  'not-enough-memory',
  'delete-not-allowed',
  'original-changed',
  'other',
  'quick-unlock-unavailable',
  'quick-unlock-expired',
  'quick-unlock-invalidated',
  'quick-unlock-failed',
  'quick-unlock-lockout',
  'container-needs-growth',
  'unsupported-media',
  'too-large',
  'tampered',
  'keyfile-required',
  'invalid-recovery-key',
  'no-recovery-key',
  'vault-file-replaced',
  'not-synced',
  'unreachable',
  'view-only',
  'remote-auth-failed',
  'host-key-unknown',
  'host-key-changed',
  'tls-error',
};

/// Normalized structured error shown in plain language with collapsible details.
class PyxisUiError implements Exception {
  PyxisUiError({
    String code = 'other',
    String message = '',
    this.hint = '',
    this.detail = '',
  }) : code = kPyxisErrorCodes.contains(code) ? code : 'other',
       message = message.isEmpty ? 'Something went wrong.' : message;

  final String code;
  final String message;
  final String hint;
  final String detail;

  factory PyxisUiError.from(Object raw) {
    if (raw is PyxisUiError) return raw;
    if (raw is FfiError) {
      return PyxisUiError(
        code: raw.code,
        message: raw.message,
        hint: raw.hint,
        detail: raw.detail,
      );
    }
    return PyxisUiError(message: raw.toString());
  }

  @override
  String toString() => hint.isNotEmpty ? '$message $hint' : message;
}

/// Displays a [PyxisUiError] with plain-language text, optional hint, and a
/// folded "Technical details" expander (matching `ui/errors.js::showError`).
class PyxisErrorBanner extends StatefulWidget {
  const PyxisErrorBanner({
    super.key,
    required this.error,
    this.prefix = '',
    this.onDismiss,
  });

  final PyxisUiError error;
  final String prefix;
  final VoidCallback? onDismiss;

  @override
  State<PyxisErrorBanner> createState() => _PyxisErrorBannerState();
}

class _PyxisErrorBannerState extends State<PyxisErrorBanner> {
  bool _showDetails = false;

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final e = widget.error;
    return Container(
      width: double.infinity,
      padding: const EdgeInsets.all(12),
      decoration: BoxDecoration(
        color: p.danger.withValues(alpha: 0.12),
        border: Border.all(color: p.danger.withValues(alpha: 0.5)),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: SelectableText(
                  '${widget.prefix}${e.message}',
                  style: TextStyle(
                    color: p.danger,
                    fontWeight: FontWeight.w500,
                  ),
                ),
              ),
              if (widget.onDismiss != null)
                IconButton(
                  icon: PyxisIcon('x', size: 16, color: p.danger),
                  visualDensity: VisualDensity.compact,
                  onPressed: widget.onDismiss,
                  tooltip: 'Dismiss',
                ),
            ],
          ),
          if (e.hint.isNotEmpty) ...[
            const SizedBox(height: 4),
            SelectableText(
              e.hint,
              style: TextStyle(color: p.text, fontSize: 13),
            ),
          ],
          if (e.detail.isNotEmpty) ...[
            const SizedBox(height: 6),
            InkWell(
              onTap: () => setState(() => _showDetails = !_showDetails),
              child: Text(
                _showDetails ? 'Hide technical details' : 'Technical details',
                style: TextStyle(
                  color: p.muted,
                  fontSize: 12,
                  decoration: TextDecoration.underline,
                ),
              ),
            ),
            if (_showDetails) ...[
              const SizedBox(height: 6),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(8),
                decoration: BoxDecoration(
                  color: p.bg,
                  borderRadius: BorderRadius.circular(6),
                ),
                child: SelectableText(
                  '${e.code}: ${e.detail}',
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 12,
                    color: p.muted,
                  ),
                ),
              ),
            ],
          ],
        ],
      ),
    );
  }
}
