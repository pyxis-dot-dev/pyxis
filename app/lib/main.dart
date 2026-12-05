import 'dart:async';
import 'dart:io';

import 'package:material_ui/material_ui.dart';
import 'package:media_kit/media_kit.dart';
import 'package:pyxis/bridge/api.dart';
import 'package:pyxis/bridge/dto.dart';
import 'package:pyxis/media/media_session.dart';
import 'package:pyxis/platform/android_channel.dart';
import 'package:pyxis/platform/pyxis_loader.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  MediaKit.ensureInitialized();
  await initPyxisBridge();
  final androidDir = Platform.isAndroid
      ? await PyxisAndroidChannel.getAppFilesDir()
      : null;
  final handle = createApp(configDir: androidDir, dataDir: androidDir);
  runApp(PyxisApp(handle: handle));
}

class PyxisApp extends StatefulWidget {
  const PyxisApp({super.key, this.handle});

  final PyxisHandle? handle;

  @override
  State<PyxisApp> createState() => _PyxisAppState();
}

class _PyxisAppState extends State<PyxisApp> with WidgetsBindingObserver {
  StreamSubscription<PyxisEvent>? _eventSub;
  MediaSession? _mediaSession;
  FfiAppInfo? _appInfo;
  FfiPlatformInfo? _platformInfo;
  String? _statusNote;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    final handle = widget.handle;
    if (handle != null) {
      _appInfo = handle.appInfo();
      _platformInfo = handle.platformInfo();
      _mediaSession = MediaSession(handle: handle);
      _eventSub = handle.subscribeEvents().listen(_onEvent);
      PyxisAndroidChannel.setOnShareReceived(() {
        unawaited(handle.onAppResumed());
      });
    }
  }

  void _onEvent(PyxisEvent event) {
    if (!mounted) return;
    event.when(
      progress: (label, done, total, cancellable) {
        setState(() => _statusNote = '$label ($done / $total)');
      },
      windowHidden: () {},
      lockedInBackground: () {
        unawaited(_mediaSession?.onVaultLocked());
        setState(() => _statusNote = 'Locked in background.');
      },
      fileDrop: (phase, count, accepted) {},
      sharedWaiting: (count) {
        setState(() => _statusNote = '$count shared file(s) waiting.');
      },
    );
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    final handle = widget.handle;
    if (handle == null) return;
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden ||
        state == AppLifecycleState.detached) {
      unawaited(handle.onAppPaused());
    } else if (state == AppLifecycleState.resumed) {
      unawaited(handle.onAppResumed());
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    unawaited(_eventSub?.cancel());
    final media = _mediaSession;
    _mediaSession = null;
    if (media != null) {
      unawaited(media.dispose());
    }
    final handle = widget.handle;
    if (handle != null) {
      unawaited(handle.shutdown());
    }
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Pyxis',
      debugShowCheckedModeBanner: false,
      theme: ThemeData.dark(useMaterial3: true),
      home: Scaffold(
        appBar: AppBar(title: const Text('Pyxis')),
        body: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 480),
            child: Padding(
              padding: const EdgeInsets.all(24),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    'Pyxis Vault',
                    style: Theme.of(context).textTheme.headlineMedium,
                  ),
                  const SizedBox(height: 12),
                  if (_appInfo != null)
                    Text(
                      'Version ${_appInfo!.version} (${_appInfo!.git}) — ${_appInfo!.license}',
                    ),
                  if (_platformInfo != null)
                    Text('Platform: ${_platformInfo!.platform}'),
                  if (_statusNote != null) ...[
                    const SizedBox(height: 12),
                    Text(_statusNote!),
                  ],
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
