import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:porthub/main.dart';
import 'package:porthub/tunnel.dart';

class Device extends Tunnel {
  TunnelState state;
  Device(this.state);
  bool restart = false;
  bool hosting = false;
  final commands = <String>[];
  @override
  Future<String> preview(String link) async {
    commands.add('preview');
    return '0123456789abcdef01234567:abcdef0123456789abcdef01';
  }

  @override
  Future<TunnelStatus> run(String command) async {
    commands.add(command);
    if (command == "enableRestart") restart = true;
    if (command == "disableRestart") restart = false;
    if (command == 'enableHosting') hosting = true;
    if (command == 'disableHosting') hosting = false;
    state = switch (command) {
      'connect' => TunnelState.connecting,
      'disconnect' || 'enroll' => TunnelState.disconnected,
      _ => state,
    };
    return TunnelStatus(
      state,
      restart: restart,
      hosting: hosting,
      hostingActive: hosting && state == TunnelState.connected,
      server: 'https://gateway.example',
      hostname: 'phone.phub',
      address: '10.20.0.2',
    );
  }
}

void main() {
  const code = '0123456789abcdef0123456789abcdef';
  const link = 'https://gateway.example/install/$code';
  test('reject non-device links and ambiguous origins', () {
    expect(installer(link)?.host, 'gateway.example');
    for (final url in [
      'http://gateway.example/install/$code',
      'https://x@gateway.example/install/$code',
      '$link?x=y',
      '$link#x',
      'https://gateway.example/join#$code',
      '$link/extra',
    ]) {
      expect(installer(url), isNull);
    }
  });
  testWidgets('explicit approval before preview and enrollment', (
    tester,
  ) async {
    final device = Device(TunnelState.unregistered);
    await tester.pumpWidget(PortHub(tunnel: device));
    await tester.pumpAndSettle();
    await tester.enterText(find.byType(TextField), link);
    await tester.tap(find.text('Use link'));
    await tester.pumpAndSettle();
    expect(device.commands, ['status']);
    expect(find.textContaining('gateway.example'), findsOneWidget);
    expect(find.textContaining(code), findsNothing);
    await tester.tap(find.text('Add phone'));
    await tester.pumpAndSettle();
    expect(device.commands, ['status', 'preview', 'enroll', 'status']);
    expect(find.text('Connect'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });
  testWidgets(
    'restoring the VPN is opt-in and never connects a stopped phone',
    (tester) async {
      final device = Device(TunnelState.disconnected);
      await tester.pumpWidget(PortHub(tunnel: device));
      await tester.pumpAndSettle();
      expect(device.restart, isFalse);
      expect(find.text('Reconnect after restart'), findsNothing);
      await tester.tap(find.byTooltip('Open settings'));
      await tester.pumpAndSettle();
      expect(find.text('Settings'), findsOneWidget);
      await tester.tap(find.text('Reconnect after restart'));
      await tester.pumpAndSettle();
      expect(device.restart, isTrue);
      expect(device.state, TunnelState.disconnected);
      await tester.tap(find.text('Reconnect after restart'));
      await tester.pumpAndSettle();
      expect(device.restart, isFalse);
      await tester.pumpWidget(const SizedBox());
    },
  );
  testWidgets('connect never claims success ahead of the platform', (
    tester,
  ) async {
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    final device = Device(TunnelState.disconnected);
    await tester.pumpWidget(PortHub(tunnel: device));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Connect'));
    await tester.pump();
    expect(find.text('Connecting…'), findsOneWidget);
    expect(find.text('Serve virtual hosts'), findsNothing);
    expect(find.text('Connected'), findsNothing);
    device.state = TunnelState.connected;
    await tester.pump(const Duration(seconds: 2));
    await tester.pump();
    expect(find.text('Connected'), findsOneWidget);
    expect(device.hosting, isFalse);
    final toggle = find.text('Serve virtual hosts');
    expect(toggle, findsNothing);
    await tester.tap(find.byTooltip('Open settings'));
    await tester.pumpAndSettle();
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(device.hosting, isTrue);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    expect(device.hosting, isFalse);
    expect(device.state, TunnelState.connected);
    await tester.tap(toggle);
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('Back'));
    await tester.pumpAndSettle();
    expect(toggle, findsNothing);
    await tester.tap(find.text('Disconnect'));
    await tester.pumpAndSettle();
    expect(find.text('Disconnected'), findsOneWidget);
    await tester.tap(find.byTooltip('Open settings'));
    await tester.pumpAndSettle();
    expect(device.hosting, isTrue);
    expect(find.text('Paused. Resumes on eligible Wi-Fi.'), findsOneWidget);
    await tester.pumpWidget(const SizedBox());
  });
}
