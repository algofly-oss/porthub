import 'package:flutter/services.dart';

enum TunnelState {
  unregistered,
  disconnected,
  connecting,
  connected,
  reconnecting,
  revoked;

  bool get running =>
      this == connected || this == connecting || this == reconnecting;
}

class TunnelStatus {
  final TunnelState state;
  final bool restart;
  final bool? hosting;
  final bool hostingActive;
  final String? server;
  final String? hostname;
  final String? address;
  final String? error;
  const TunnelStatus(
    this.state, {
    this.restart = false,
    this.hosting,
    this.hostingActive = false,
    this.server,
    this.hostname,
    this.address,
    this.error,
  });

  factory TunnelStatus.fromMap(Map data) {
    final state = TunnelState.values.byName(data['state'] as String);
    return TunnelStatus(
      state,
      restart: data['restart'] == true,
      hosting: data['hosting'] as bool?,
      hostingActive: data['hostingActive'] == true,
      server: data['server'],
      hostname: data['hostname'],
      address: data['address'],
      error: data['error'],
    );
  }
}

/// Only public status data crosses back into Flutter. Pending enrollment and
/// long-lived credentials are held by the native process.
class Tunnel {
  static const _channel = MethodChannel('dev.porthub.mobile/tunnel');
  Future<TunnelStatus> run(String command) async {
    final response = await _channel.invokeMapMethod<String, dynamic>(command);
    if (response == null) throw PlatformException(code: 'unavailable');
    return TunnelStatus.fromMap(response);
  }

  Future<String> preview(String link) async {
    final peer = await _channel.invokeMethod<String>('preview', link);
    if (peer == null ||
        !RegExp(r'^[a-f0-9]{24}:[a-f0-9]{24}$').hasMatch(peer)) {
      throw PlatformException(code: 'invalid');
    }
    return peer;
  }
}

Uri? installer(String raw) {
  final url = Uri.tryParse(raw);
  if (url == null ||
      url.scheme != 'https' ||
      url.host.isEmpty ||
      url.userInfo.isNotEmpty ||
      url.hasQuery ||
      url.hasFragment ||
      url.port < 1 ||
      url.port > 65535 ||
      url.toString() != raw ||
      !RegExp(r'^/install/[a-zA-Z0-9]{32}$').hasMatch(url.path)) {
    return null;
  }
  return url;
}

String problem(String? code) => switch (code) {
  'wifi' => 'Connect to Wi-Fi with a private IPv4 address and try again.',
  'invalid' => 'Use the private device link from PortHub.',
  'expired' => 'This link expired or was used. Create a new device link.',
  'permission' => 'Allow the VPN connection in the system prompt to continue.',
  'storage' =>
    'Unlock your phone and check secure storage before trying again.',
  'revoked' => 'Access was revoked. Ask your administrator for a new link.',
  'conflict' => 'This device is already connected elsewhere.',
  _ => 'Couldn’t reach PortHub. Check your connection and try again.',
};
