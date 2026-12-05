import 'package:flutter_test/flutter_test.dart';
import 'package:pyxis/main.dart';

void main() {
  testWidgets('PyxisApp renders shell cleanly without native handle', (
    WidgetTester tester,
  ) async {
    await tester.pumpWidget(const PyxisApp());
    expect(find.text('Pyxis'), findsOneWidget);
    expect(find.text('Pyxis Vault'), findsOneWidget);
  });
}
