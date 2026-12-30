import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/core/file_date.dart';
import 'package:pyxis/core/format.dart';

enum SortKey {
  name('Name'),
  date('Date'),
  size('Size'),
  type('Type');

  const SortKey(this.label);
  final String label;
}

enum SortDir { asc, desc }

/// The timeline has the photos and videos of a folder and all in it, by date.
enum ViewMode { grid, list, timeline }

/// One item displayed in the browser grid or list (either a folder or a file).
class BrowserItem {
  BrowserItem.folder({
    required this.path,
    required this.name,
    required this.fileCount,
  }) : entry = null;

  BrowserItem.file(FfiEntryInfo this.entry)
    : path = entry.name,
      name = _baseName(entry.name),
      fileCount = 0;

  final String path;
  final String name;
  final int fileCount;
  final FfiEntryInfo? entry;

  late final FileDate? date = entry?.date;

  bool get isFolder => entry == null;
  String get selectionKey => isFolder ? 'f:$path' : 'e:${entry!.id}';

  FfiItemRef toItemRef() => isFolder
      ? FfiItemRef.folder(path: path)
      : FfiItemRef.entry(id: entry!.id);

  static String _baseName(String fullPath) {
    final idx = fullPath.lastIndexOf('/');
    return idx >= 0 ? fullPath.substring(idx + 1) : fullPath;
  }
}

/// Tree node representing one folder in the vault sidebar.
class FolderNode {
  FolderNode({
    required this.path,
    required this.name,
    this.directFiles = 0,
    this.totalFiles = 0,
    List<FolderNode>? children,
  }) : children = children ?? [];

  final String path;
  final String name;
  int directFiles;
  int totalFiles;
  final List<FolderNode> children;
}

/// Returns `[(label, folderPath), ...]` breadcrumbs for [folder] (`""` = root).
List<({String label, String path})> breadcrumbsOf(String folder) {
  final out = <({String label, String path})>[(label: 'Vault', path: '')];
  if (folder.isEmpty) return out;
  final parts = folder.split('/').where((p) => p.isNotEmpty).toList();
  var acc = '';
  for (final part in parts) {
    acc = acc.isEmpty ? part : '$acc/$part';
    out.add((label: part, path: acc));
  }
  return out;
}

/// Returns the parent folder path (`""` for top-level folders or root).
String parentFolderOf(String folder) {
  final idx = folder.lastIndexOf('/');
  return idx > 0 ? folder.substring(0, idx) : '';
}

/// Normalizes a tag string similarly to `pyxis-core/src/tags.rs`.
String normalizeTag(String raw) {
  return raw.trim().replaceAll(RegExp(r'\s+'), ' ');
}

/// Builds a sorted recursive [FolderNode] tree from [list].
FolderNode buildFolderTree(FfiEntryList list) {
  final root = FolderNode(path: '', name: 'Vault');
  final byPath = <String, FolderNode>{'': root};

  FolderNode ensureFolder(String folderPath) {
    if (folderPath.isEmpty) return root;
    final existing = byPath[folderPath];
    if (existing != null) return existing;
    final parts = folderPath.split('/').where((p) => p.isNotEmpty).toList();
    var current = root;
    var acc = '';
    for (final part in parts) {
      acc = acc.isEmpty ? part : '$acc/$part';
      var node = byPath[acc];
      if (node == null) {
        node = FolderNode(path: acc, name: part);
        byPath[acc] = node;
        current.children.add(node);
      }
      current = node;
    }
    return current;
  }

  for (final folder in list.folders) {
    ensureFolder(folder);
  }

  for (final entry in list.entries) {
    final slash = entry.name.lastIndexOf('/');
    final dir = slash > 0 ? entry.name.substring(0, slash) : '';
    final node = ensureFolder(dir);
    node.directFiles++;

    // Increment totalFiles along ancestor chain.
    root.totalFiles++;
    if (dir.isNotEmpty) {
      var acc = '';
      for (final part in dir.split('/').where((p) => p.isNotEmpty)) {
        acc = acc.isEmpty ? part : '$acc/$part';
        byPath[acc]?.totalFiles++;
      }
    }
  }

  void sortRecursively(FolderNode node) {
    node.children.sort((a, b) => naturalCompare(a.name, b.name));
    for (final child in node.children) {
      sortRecursively(child);
    }
  }

  sortRecursively(root);
  return root;
}

/// Lists folders and files for the current view, applying search, tag filters,
/// and sorting (folders always first, matching `ui/tree.js`).
List<BrowserItem> listBrowserItems({
  required FfiEntryList list,
  required String folder,
  String search = '',
  bool searchWholeVault = true,
  Set<String> activeTags = const {},
  SortKey sortKey = SortKey.name,
  SortDir sortDir = SortDir.asc,
  bool timeline = false,
}) {
  final query = search.trim().toLowerCase();
  final lowerTags = activeTags.map((t) => t.toLowerCase()).toSet();
  final filtering = query.isNotEmpty || lowerTags.isNotEmpty;

  bool entryMatches(FfiEntryInfo e) {
    if (query.isNotEmpty && !e.name.toLowerCase().contains(query)) {
      return false;
    }
    if (lowerTags.isNotEmpty) {
      final entryTags = e.tags.map((t) => t.toLowerCase()).toSet();
      for (final req in lowerTags) {
        if (!entryTags.contains(req)) return false;
      }
    }
    return true;
  }

  final prefix = folder.isEmpty ? '' : '$folder/';

  if (timeline) {
    final media = [
      for (final e in list.entries)
        if ((e.kind == 'image' || e.kind == 'video') &&
            (e.name.startsWith(prefix) || (filtering && searchWholeVault)) &&
            entryMatches(e))
          BrowserItem.file(e),
    ];
    final dir = sortKey == SortKey.date ? sortDir : SortDir.desc;
    return media..sort((a, b) => _compareItems(a, b, SortKey.date, dir));
  }

  if (filtering) {
    final matched = <BrowserItem>[];
    for (final e in list.entries) {
      if (!searchWholeVault && prefix.isNotEmpty && !e.name.startsWith(prefix)) {
        continue;
      }
      if (entryMatches(e)) {
        matched.add(BrowserItem.file(e));
      }
    }
    matched.sort((a, b) => _compareItems(a, b, sortKey, sortDir));
    return matched;
  }

  final childFolderCounts = <String, int>{};

  // Include explicit empty folders directly under `folder`.
  for (final f in list.folders) {
    if (prefix.isEmpty) {
      final first = f.split('/').firstWhere((p) => p.isNotEmpty, orElse: () => '');
      if (first.isNotEmpty) {
        childFolderCounts.putIfAbsent(first, () => 0);
      }
    } else if (f.startsWith(prefix)) {
      final rest = f.substring(prefix.length);
      final first = rest.split('/').firstWhere((p) => p.isNotEmpty, orElse: () => '');
      if (first.isNotEmpty) {
        childFolderCounts.putIfAbsent('$prefix$first', () => 0);
      }
    }
  }

  final directFiles = <BrowserItem>[];
  for (final e in list.entries) {
    if (prefix.isNotEmpty && !e.name.startsWith(prefix)) continue;
    final rest = prefix.isEmpty ? e.name : e.name.substring(prefix.length);
    final slash = rest.indexOf('/');
    if (slash < 0) {
      directFiles.add(BrowserItem.file(e));
    } else {
      final childName = rest.substring(0, slash);
      if (childName.isNotEmpty) {
        final childPath = prefix.isEmpty ? childName : '$prefix$childName';
        childFolderCounts[childPath] = (childFolderCounts[childPath] ?? 0) + 1;
      }
    }
  }

  final folders = childFolderCounts.entries.map((kv) {
    final idx = kv.key.lastIndexOf('/');
    final label = idx >= 0 ? kv.key.substring(idx + 1) : kv.key;
    return BrowserItem.folder(path: kv.key, name: label, fileCount: kv.value);
  }).toList();

  folders.sort((a, b) => _compareItems(a, b, sortKey, sortDir));
  directFiles.sort((a, b) => _compareItems(a, b, sortKey, sortDir));
  return [...folders, ...directFiles];
}

/// Files that follow each other and are of the same month. Folders, and what
/// has no date, are under no month.
List<({String? month, List<BrowserItem> items})> groupByMonth(
  List<BrowserItem> items,
) {
  final groups = <({String? month, List<BrowserItem> items})>[];
  int? current;
  for (final item in items) {
    final date = item.date;
    if (groups.isEmpty || date?.month != current) {
      current = date?.month;
      final label = date != null
          ? monthLabel(date.time)
          : (item.isFolder ? null : 'No date');
      groups.add((month: label, items: []));
    } else if (date == null && !item.isFolder && groups.last.month == null) {
      groups.add((month: 'No date', items: []));
    }
    groups.last.items.add(item);
  }
  return groups;
}

int _compareItems(BrowserItem a, BrowserItem b, SortKey key, SortDir dir) {
  if (a.isFolder != b.isFolder) return a.isFolder ? -1 : 1;
  int cmp;
  if (a.isFolder && b.isFolder) {
    cmp = naturalCompare(a.name, b.name);
  } else {
    final ea = a.entry!;
    final eb = b.entry!;
    // What has no date comes last, whatever the direction.
    if (key == SortKey.date && (a.date == null) != (b.date == null)) {
      return a.date == null ? 1 : -1;
    }
    cmp = switch (key) {
      SortKey.name => naturalCompare(a.name, b.name),
      SortKey.date => a.date == null ? 0 : a.date!.time.compareTo(b.date!.time),
      SortKey.size => ea.size.compareTo(eb.size),
      SortKey.type => ea.kind.compareTo(eb.kind),
    };
    if (cmp == 0) cmp = naturalCompare(ea.name, eb.name);
  }
  return dir == SortDir.asc ? cmp : -cmp;
}

/// Returns image entries in deterministic path order for Viewer / Slideshow.
List<FfiEntryInfo> imagesInScope(
  FfiEntryList list, {
  String folder = '',
  bool recursive = false,
}) {
  final prefix = folder.isEmpty ? '' : '$folder/';
  final images = list.entries.where((e) {
    if (e.kind != 'image') return false;
    if (prefix.isNotEmpty && !e.name.startsWith(prefix)) return false;
    if (!recursive) {
      final rest = prefix.isEmpty ? e.name : e.name.substring(prefix.length);
      if (rest.contains('/')) return false;
    }
    return true;
  }).toList();
  images.sort((a, b) => comparePaths(a.name, b.name));
  return images;
}

/// Puts a folder's files before its sub-folders (matching `ui/tree.js::comparePaths`).
int comparePaths(String a, String b) {
  final pa = a.split('/');
  final pb = b.split('/');
  final minLen = pa.length < pb.length ? pa.length : pb.length;
  for (var i = 0; i < minLen; i++) {
    final aIsFile = i == pa.length - 1;
    final bIsFile = i == pb.length - 1;
    if (aIsFile != bIsFile) return aIsFile ? -1 : 1;
    final cmp = naturalCompare(pa[i], pb[i]);
    if (cmp != 0) return cmp;
  }
  return pa.length.compareTo(pb.length);
}
