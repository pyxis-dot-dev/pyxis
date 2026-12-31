import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:pyxis/core/secure_clipboard.dart';
import 'package:pyxis/core/theme.dart';

/// Pure-Flutter, 100% offline Markdown preview widget.
///
/// Security invariants:
/// * Zero network requests (no remote images).
/// * Zero external URL launches (links render as styled inline text with a
///   muted destination hint rather than launching a browser).
/// * When [secureClipboard] is provided, copying selected text routes through
///   [SecureClipboardController.copySensitive] (30s auto-clear & wipe on lock).
class PyxisMarkdownPreview extends StatefulWidget {
  const PyxisMarkdownPreview({
    super.key,
    required this.markdown,
    this.fontSize = 15,
    this.padding = const EdgeInsets.symmetric(horizontal: 28, vertical: 24),
    this.secureClipboard,
  });

  final String markdown;
  final double fontSize;
  final EdgeInsetsGeometry padding;
  final SecureClipboardController? secureClipboard;

  @override
  State<PyxisMarkdownPreview> createState() => _PyxisMarkdownPreviewState();
}

class _PyxisMarkdownPreviewState extends State<PyxisMarkdownPreview> {
  String _selectedText = '';

  double get fontSize => widget.fontSize;

  void _copySelectedToSecureClipboard() {
    final clip = widget.secureClipboard;
    if (clip == null || _selectedText.isEmpty) return;
    unawaited(clip.copySensitive(_selectedText));
  }

  @override
  Widget build(BuildContext context) {
    final p = PyxisPalette.of(context);
    final blocks = _parseBlocks(widget.markdown);
    if (blocks.isEmpty) {
      return Center(
        child: Text(
          'Nothing to preview yet.',
          style: TextStyle(color: p.muted, fontSize: fontSize),
        ),
      );
    }

    final clip = widget.secureClipboard;
    Widget area = SelectionArea(
      onSelectionChanged: clip == null
          ? null
          : (content) => _selectedText = content?.plainText ?? '',
      contextMenuBuilder: clip == null
          ? null
          : (menuContext, selectableRegionState) {
              final items = selectableRegionState.contextMenuButtonItems
                  .where((item) => item.type != ContextMenuButtonType.share)
                  .map((item) {
                    if (item.type != ContextMenuButtonType.copy) return item;
                    return ContextMenuButtonItem(
                      label: item.label,
                      type: item.type,
                      onPressed: () {
                        _copySelectedToSecureClipboard();
                        selectableRegionState.hideToolbar();
                      },
                    );
                  })
                  .toList();
              return AdaptiveTextSelectionToolbar.buttonItems(
                anchors: selectableRegionState.contextMenuAnchors,
                buttonItems: items,
              );
            },
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (var i = 0; i < blocks.length; i++) ...[
            if (i > 0) const SizedBox(height: 12),
            _buildBlock(p, blocks[i]),
          ],
        ],
      ),
    );

    if (clip != null) {
      area = Actions(
        actions: <Type, Action<Intent>>{
          CopySelectionTextIntent: CallbackAction<CopySelectionTextIntent>(
            onInvoke: (_) {
              _copySelectedToSecureClipboard();
              return null;
            },
          ),
        },
        child: area,
      );
    }

    return SingleChildScrollView(
      padding: widget.padding,
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 780),
          child: area,
        ),
      ),
    );
  }

  Widget _buildBlock(PyxisPalette p, _MdBlock block) {
    final baseStyle = TextStyle(
      fontSize: fontSize,
      height: 1.65,
      color: p.text,
    );

    return switch (block) {
      _MdHeading(:final level, :final text) => Padding(
        padding: EdgeInsets.only(top: level <= 2 ? 10 : 4, bottom: 2),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text.rich(
              _parseInline(
                p,
                text,
                baseStyle.copyWith(
                  fontSize: _headingSize(level),
                  fontWeight: FontWeight.w700,
                  height: 1.3,
                  letterSpacing: level == 1 ? -0.3 : 0,
                ),
              ),
            ),
            if (level <= 2) ...[
              const SizedBox(height: 6),
              Divider(height: 1, color: p.line),
            ],
          ],
        ),
      ),
      _MdCodeBlock(:final language, :final code) => Container(
        decoration: BoxDecoration(
          color: p.panel,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: p.line),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (language.isNotEmpty)
              Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 12,
                  vertical: 5,
                ),
                decoration: BoxDecoration(
                  color: p.panel2,
                  borderRadius: const BorderRadius.vertical(top: Radius.circular(9)),
                  border: Border(bottom: BorderSide(color: p.line)),
                ),
                child: Text(
                  language,
                  style: TextStyle(
                    fontFamily: 'monospace',
                    fontSize: 11,
                    fontWeight: FontWeight.w600,
                    color: p.muted,
                  ),
                ),
              ),
            SingleChildScrollView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.all(14),
              child: Text(
                code,
                style: TextStyle(
                  fontFamily: 'monospace',
                  fontSize: (fontSize - 1.5).clamp(11.0, 22.0),
                  height: 1.55,
                  color: p.text,
                ),
              ),
            ),
          ],
        ),
      ),
      _MdQuote(:final text) => Container(
        padding: const EdgeInsets.fromLTRB(14, 10, 14, 10),
        decoration: BoxDecoration(
          color: p.panel.withValues(alpha: 0.6),
          borderRadius: const BorderRadius.horizontal(
            right: Radius.circular(8),
          ),
          border: Border(
            left: BorderSide(color: p.accent, width: 3),
          ),
        ),
        child: Text.rich(
          _parseInline(
            p,
            text,
            baseStyle.copyWith(
              color: p.muted,
              fontStyle: FontStyle.italic,
            ),
          ),
        ),
      ),
      _MdRule() => Padding(
        padding: const EdgeInsets.symmetric(vertical: 8),
        child: Divider(height: 1, color: p.line),
      ),
      _MdList(:final items) => Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          for (var i = 0; i < items.length; i++) ...[
            if (i > 0) const SizedBox(height: 6),
            Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                SizedBox(
                  width: 28,
                  child: items[i].checked != null
                      ? Padding(
                          padding: const EdgeInsets.only(top: 3),
                          child: Container(
                            width: 16,
                            height: 16,
                            decoration: BoxDecoration(
                              color: items[i].checked!
                                  ? p.accent
                                  : Colors.transparent,
                              borderRadius: BorderRadius.circular(4),
                              border: Border.all(
                                color: items[i].checked! ? p.accent : p.muted,
                              ),
                            ),
                            child: items[i].checked!
                                ? Center(
                                    child: PyxisIcon(
                                      'check-dark',
                                      size: 11,
                                      color: p.onAccent,
                                    ),
                                  )
                                : null,
                          ),
                        )
                      : Text(
                          items[i].marker,
                          style: baseStyle.copyWith(
                            color: p.accent,
                            fontWeight: FontWeight.w600,
                          ),
                        ),
                ),
                Expanded(
                  child: Text.rich(
                    _parseInline(
                      p,
                      items[i].text,
                      items[i].checked == true
                          ? baseStyle.copyWith(
                              color: p.muted,
                              decoration: TextDecoration.lineThrough,
                            )
                          : baseStyle,
                    ),
                  ),
                ),
              ],
            ),
          ],
        ],
      ),
      _MdTable(:final headers, :final alignments, :final rows) => Container(
        decoration: BoxDecoration(
          color: p.panel,
          borderRadius: BorderRadius.circular(10),
          border: Border.all(color: p.line),
        ),
        clipBehavior: Clip.antiAlias,
        child: Table(
          border: TableBorder.symmetric(
            inside: BorderSide(color: p.line),
          ),
          defaultVerticalAlignment: TableCellVerticalAlignment.middle,
          children: [
            TableRow(
              decoration: BoxDecoration(color: p.panel2),
              children: [
                for (var c = 0; c < headers.length; c++)
                  Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 12,
                      vertical: 8,
                    ),
                    child: Text.rich(
                      _parseInline(
                        p,
                        headers[c],
                        baseStyle.copyWith(
                          fontWeight: FontWeight.w700,
                          fontSize: (fontSize - 1).clamp(11.0, 24.0),
                        ),
                      ),
                      textAlign: c < alignments.length
                          ? alignments[c]
                          : TextAlign.left,
                    ),
                  ),
              ],
            ),
            for (final row in rows)
              TableRow(
                children: [
                  for (var c = 0; c < headers.length; c++)
                    Padding(
                      padding: const EdgeInsets.symmetric(
                        horizontal: 12,
                        vertical: 8,
                      ),
                      child: Text.rich(
                        _parseInline(
                          p,
                          c < row.length ? row[c] : '',
                          baseStyle.copyWith(
                            fontSize: (fontSize - 1).clamp(11.0, 24.0),
                          ),
                        ),
                        textAlign: c < alignments.length
                            ? alignments[c]
                            : TextAlign.left,
                      ),
                    ),
                ],
              ),
          ],
        ),
      ),
      _MdParagraph(:final text) => Text.rich(_parseInline(p, text, baseStyle)),
    };
  }

  double _headingSize(int level) => switch (level) {
    1 => fontSize + 11,
    2 => fontSize + 7,
    3 => fontSize + 4,
    4 => fontSize + 2,
    _ => fontSize + 1,
  };
}

sealed class _MdBlock {
  const _MdBlock();
}

final class _MdHeading extends _MdBlock {
  const _MdHeading(this.level, this.text);
  final int level;
  final String text;
}

final class _MdParagraph extends _MdBlock {
  const _MdParagraph(this.text);
  final String text;
}

final class _MdCodeBlock extends _MdBlock {
  const _MdCodeBlock(this.language, this.code);
  final String language;
  final String code;
}

final class _MdQuote extends _MdBlock {
  const _MdQuote(this.text);
  final String text;
}

final class _MdRule extends _MdBlock {
  const _MdRule();
}

final class _MdListItem {
  const _MdListItem({required this.marker, required this.text, this.checked});
  final String marker;
  final String text;
  final bool? checked;
}

final class _MdList extends _MdBlock {
  const _MdList(this.items);
  final List<_MdListItem> items;
}

final class _MdTable extends _MdBlock {
  const _MdTable({
    required this.headers,
    required this.alignments,
    required this.rows,
  });
  final List<String> headers;
  final List<TextAlign> alignments;
  final List<List<String>> rows;
}

final RegExp _headingRe = RegExp(r'^(#{1,6})\s+(.*)$');
final RegExp _ruleRe = RegExp(r'^\s*([-*_])(?:\s*\1){2,}\s*$');
final RegExp _taskRe = RegExp(r'^\s*[-*+]\s+\[([ xX])\]\s+(.*)$');
final RegExp _bulletRe = RegExp(r'^\s*[-*+]\s+(.*)$');
final RegExp _orderedRe = RegExp(r'^\s*(\d+\.)\s+(.*)$');
final RegExp _tableAlignCellRe = RegExp(r'^:?-{1,}:?$');

List<String> _splitTableRow(String line) {
  var trimmed = line.trim();
  if (trimmed.startsWith('|')) trimmed = trimmed.substring(1);
  if (trimmed.endsWith('|')) trimmed = trimmed.substring(0, trimmed.length - 1);
  return [for (final cell in trimmed.split('|')) cell.trim()];
}

List<TextAlign>? _parseTableAlignments(String line) {
  if (!line.contains('|')) return null;
  final cells = _splitTableRow(line);
  if (cells.isEmpty) return null;
  final alignments = <TextAlign>[];
  for (final cell in cells) {
    if (!_tableAlignCellRe.hasMatch(cell)) return null;
    final left = cell.startsWith(':');
    final right = cell.endsWith(':');
    if (left && right) {
      alignments.add(TextAlign.center);
    } else if (right) {
      alignments.add(TextAlign.right);
    } else {
      alignments.add(TextAlign.left);
    }
  }
  return alignments;
}

bool _isTableStart(List<String> lines, int index) {
  if (index + 1 >= lines.length) return false;
  final headerLine = lines[index];
  if (!headerLine.contains('|')) return false;
  final alignments = _parseTableAlignments(lines[index + 1]);
  if (alignments == null) return false;
  final headers = _splitTableRow(headerLine);
  return headers.isNotEmpty && headers.length == alignments.length;
}

List<_MdBlock> _parseBlocks(String src) {
  final lines = src.replaceAll('\r\n', '\n').split('\n');
  final blocks = <_MdBlock>[];
  var i = 0;

  while (i < lines.length) {
    final line = lines[i];
    final trimmed = line.trim();
    if (trimmed.isEmpty) {
      i++;
      continue;
    }

    // Fenced code block.
    if (trimmed.startsWith('```')) {
      final lang = trimmed.substring(3).trim();
      final buf = StringBuffer();
      i++;
      while (i < lines.length && !lines[i].trim().startsWith('```')) {
        if (buf.isNotEmpty) buf.writeln();
        buf.write(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      blocks.add(_MdCodeBlock(lang, buf.toString()));
      continue;
    }

    // Heading.
    final heading = _headingRe.firstMatch(line);
    if (heading != null) {
      blocks.add(_MdHeading(heading.group(1)!.length, heading.group(2)!.trim()));
      i++;
      continue;
    }

    // Horizontal rule.
    if (_ruleRe.hasMatch(line)) {
      blocks.add(const _MdRule());
      i++;
      continue;
    }

    // Blockquote.
    if (trimmed.startsWith('>')) {
      final buf = <String>[];
      while (i < lines.length && lines[i].trim().startsWith('>')) {
        final t = lines[i].trim();
        buf.add(t.length > 1 && t[1] == ' ' ? t.substring(2) : t.substring(1));
        i++;
      }
      blocks.add(_MdQuote(buf.join('\n')));
      continue;
    }

    // List (task, bullet, or numbered).
    if (_taskRe.hasMatch(line) ||
        _bulletRe.hasMatch(line) ||
        _orderedRe.hasMatch(line)) {
      final items = <_MdListItem>[];
      while (i < lines.length) {
        final l = lines[i];
        final task = _taskRe.firstMatch(l);
        if (task != null) {
          items.add(
            _MdListItem(
              marker: '',
              text: task.group(2)!,
              checked: task.group(1)!.toLowerCase() == 'x',
            ),
          );
          i++;
          continue;
        }
        final bullet = _bulletRe.firstMatch(l);
        if (bullet != null) {
          items.add(_MdListItem(marker: '•', text: bullet.group(1)!));
          i++;
          continue;
        }
        final ordered = _orderedRe.firstMatch(l);
        if (ordered != null) {
          items.add(_MdListItem(marker: ordered.group(1)!, text: ordered.group(2)!));
          i++;
          continue;
        }
        break;
      }
      blocks.add(_MdList(items));
      continue;
    }

    // GFM pipe table.
    if (_isTableStart(lines, i)) {
      final headers = _splitTableRow(lines[i]);
      final alignments = _parseTableAlignments(lines[i + 1])!;
      i += 2;
      final rows = <List<String>>[];
      while (i < lines.length) {
        final l = lines[i];
        final t = l.trim();
        if (t.isEmpty ||
            !t.contains('|') ||
            t.startsWith('```') ||
            t.startsWith('>') ||
            _headingRe.hasMatch(l) ||
            _ruleRe.hasMatch(l)) {
          break;
        }
        rows.add(_splitTableRow(l));
        i++;
      }
      blocks.add(_MdTable(headers: headers, alignments: alignments, rows: rows));
      continue;
    }

    // Paragraph (join contiguous plain lines).
    final para = <String>[];
    while (i < lines.length) {
      final l = lines[i];
      final t = l.trim();
      if (t.isEmpty ||
          t.startsWith('```') ||
          t.startsWith('>') ||
          _headingRe.hasMatch(l) ||
          _ruleRe.hasMatch(l) ||
          _taskRe.hasMatch(l) ||
          _bulletRe.hasMatch(l) ||
          _orderedRe.hasMatch(l) ||
          _isTableStart(lines, i)) {
        break;
      }
      para.add(l);
      i++;
    }
    blocks.add(_MdParagraph(para.join('\n')));
  }

  return blocks;
}

final RegExp _inlineRe = RegExp(
  r'(`[^`\n]+`|!\[[^\]\n]*\]\([^)\n]*\)|\*\*[^*\n]+\*\*|(?<![A-Za-z0-9_])__[^_\n]+__(?![A-Za-z0-9_])|~~[^~\n]+~~|\*[^*\n]+\*|(?<![A-Za-z0-9_])_[^_\n]+_(?![A-Za-z0-9_])|\[[^\]\n]+\]\([^)\n]+\))',
);

TextSpan _parseInline(PyxisPalette p, String text, TextStyle base) {
  final spans = <InlineSpan>[];
  var cursor = 0;

  for (final m in _inlineRe.allMatches(text)) {
    if (m.start > cursor) {
      spans.add(TextSpan(text: text.substring(cursor, m.start)));
    }
    final tok = m.group(0)!;
    if (tok.startsWith('`') && tok.endsWith('`') && tok.length >= 2) {
      spans.add(
        WidgetSpan(
          alignment: PlaceholderAlignment.baseline,
          baseline: TextBaseline.alphabetic,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 5, vertical: 1),
            decoration: BoxDecoration(
              color: p.panel2,
              borderRadius: BorderRadius.circular(5),
              border: Border.all(color: p.line),
            ),
            child: Text(
              tok.substring(1, tok.length - 1),
              style: base.copyWith(
                fontFamily: 'monospace',
                fontSize: (base.fontSize ?? 15) - 1.5,
                color: p.accent,
              ),
            ),
          ),
        ),
      );
    } else if (tok.startsWith('![')) {
      final sep = tok.indexOf('](');
      if (sep >= 2 && tok.endsWith(')')) {
        final alt = tok.substring(2, sep).trim();
        final label = alt.isNotEmpty ? '[Image: $alt]' : '[Image]';
        spans.add(
          WidgetSpan(
            alignment: PlaceholderAlignment.baseline,
            baseline: TextBaseline.alphabetic,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 1),
              decoration: BoxDecoration(
                color: p.panel2,
                borderRadius: BorderRadius.circular(5),
                border: Border.all(color: p.line),
              ),
              child: Text(
                label,
                style: base.copyWith(
                  fontSize: (base.fontSize ?? 15) - 1.5,
                  color: p.muted,
                  fontStyle: FontStyle.italic,
                ),
              ),
            ),
          ),
        );
      } else {
        spans.add(TextSpan(text: tok));
      }
    } else if ((tok.startsWith('**') && tok.endsWith('**')) ||
        (tok.startsWith('__') && tok.endsWith('__'))) {
      spans.add(
        TextSpan(
          text: tok.substring(2, tok.length - 2),
          style: base.copyWith(fontWeight: FontWeight.w700),
        ),
      );
    } else if (tok.startsWith('~~') && tok.endsWith('~~')) {
      spans.add(
        TextSpan(
          text: tok.substring(2, tok.length - 2),
          style: base.copyWith(
            decoration: TextDecoration.lineThrough,
            color: p.muted,
          ),
        ),
      );
    } else if ((tok.startsWith('*') && tok.endsWith('*')) ||
        (tok.startsWith('_') && tok.endsWith('_'))) {
      spans.add(
        TextSpan(
          text: tok.substring(1, tok.length - 1),
          style: base.copyWith(fontStyle: FontStyle.italic),
        ),
      );
    } else if (tok.startsWith('[')) {
      final sep = tok.indexOf('](');
      if (sep > 0 && tok.endsWith(')')) {
        final label = tok.substring(1, sep);
        final dest = tok.substring(sep + 2, tok.length - 1);
        spans.add(
          TextSpan(
            text: label,
            style: base.copyWith(
              color: p.accent,
              decoration: TextDecoration.underline,
              decorationColor: p.accent.withValues(alpha: 0.6),
            ),
          ),
        );
        if (dest.isNotEmpty) {
          spans.add(
            TextSpan(
              text: ' ($dest)',
              style: base.copyWith(
                fontSize: (base.fontSize ?? 15) - 2,
                color: p.muted,
              ),
            ),
          );
        }
      } else {
        spans.add(TextSpan(text: tok));
      }
    } else {
      spans.add(TextSpan(text: tok));
    }
    cursor = m.end;
  }

  if (cursor < text.length) {
    spans.add(TextSpan(text: text.substring(cursor)));
  }

  return TextSpan(style: base, children: spans);
}
