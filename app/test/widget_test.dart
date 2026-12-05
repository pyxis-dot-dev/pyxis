import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/main.dart';

import 'fake_backend.dart';

void main() {
  testWidgets('PyxisApp launches on StartScreen with FakePyxisBackend', (
    WidgetTester tester,
  ) async {
    final backend = FakePyxisBackend();
    await tester.pumpWidget(PyxisApp(backend: backend));
    await tester.pumpAndSettle();

    expect(find.text('Pyxis'), findsOneWidget);
    expect(find.text('Open vault…'), findsOneWidget);
    expect(find.text('New vault…'), findsOneWidget);
  });
}
