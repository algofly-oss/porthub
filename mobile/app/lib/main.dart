import 'dart:async';

import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';

import 'enroll.dart';
import 'tunnel.dart';

void main() => runApp(PortHub(tunnel: Tunnel()));

class PortHub extends StatelessWidget {
  const PortHub({super.key, required this.tunnel});
  final Tunnel tunnel;

  ThemeData theme(Brightness brightness) {
    final dark = brightness == Brightness.dark;
    final colors =
        ColorScheme.fromSeed(
          seedColor: const Color(0xff3762e6),
          brightness: brightness,
        ).copyWith(
          primary: dark ? const Color(0xffadc6ff) : const Color(0xff2855ce),
          surface: dark ? const Color(0xff1f2023) : const Color(0xfffafbfe),
        );
    final style = ButtonStyle(
      minimumSize: const WidgetStatePropertyAll(Size(0, 54)),
      shape: WidgetStatePropertyAll(
        RoundedRectangleBorder(borderRadius: BorderRadius.circular(14)),
      ),
      textStyle: const WidgetStatePropertyAll(
        TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
      ),
    );
    return ThemeData(
      colorScheme: colors,
      scaffoldBackgroundColor: colors.surface,
      outlinedButtonTheme: OutlinedButtonThemeData(style: style),
      filledButtonTheme: FilledButtonThemeData(style: style),
    );
  }

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'PortHub',
    debugShowCheckedModeBanner: false,
    theme: theme(Brightness.light),
    darkTheme: theme(Brightness.dark),
    home: Home(tunnel: tunnel),
  );
}

class Home extends StatefulWidget {
  const Home({super.key, required this.tunnel});
  final Tunnel tunnel;
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  Timer? timer;
  late final AppLifecycleListener lifecycle;
  TunnelStatus? status;
  bool busy = false;
  bool showSettings = false;
  String? error;
  int generation = 0;

  @override
  void initState() {
    super.initState();
    lifecycle = AppLifecycleListener(
      onResume: refresh,
      onHide: () => timer?.cancel(),
    );
    refresh();
  }

  @override
  void dispose() {
    timer?.cancel();
    lifecycle.dispose();
    super.dispose();
  }

  void refresh() {
    if (!busy) run('status');
  }

  Future<void> run(String command) async {
    if (busy) return;
    final request = ++generation;
    timer?.cancel();
    if (command != 'status') {
      setState(() {
        busy = true;
        error = null;
      });
    }
    try {
      final next = await widget.tunnel.run(command);
      if (!mounted || request != generation) return;
      setState(() {
        status = next;
        if (next.state == TunnelState.unregistered ||
            next.state == TunnelState.revoked) {
          showSettings = false;
        }
        if (command != 'status' || next.state.running) error = null;
      });
    } catch (e) {
      if (!mounted || request != generation) return;
      setState(() {
        if (command == 'status') status = null;
        error = problem(e is PlatformException ? e.code : null);
      });
    } finally {
      if (mounted && request == generation) {
        if (busy) setState(() => busy = false);
        final state = status?.state;
        if (state != null &&
            state != TunnelState.unregistered &&
            state != TunnelState.revoked &&
            WidgetsBinding.instance.lifecycleState ==
                AppLifecycleState.resumed) {
          timer = Timer(
            Duration(
              seconds:
                  state == TunnelState.connecting ||
                      state == TunnelState.reconnecting
                  ? 1
                  : 4,
            ),
            refresh,
          );
        }
      }
    }
  }

  Future<void> remove() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Remove this network?'),
        content: const Text(
          'You’ll need a new device link to add this phone again.',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context, false),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(context, true),
            child: const Text('Remove'),
          ),
        ],
      ),
    );
    if (mounted && confirmed == true) await run('forget');
  }

  @override
  Widget build(BuildContext context) {
    final current = status;
    final enrolled =
        current != null && current.state != TunnelState.unregistered;
    return PopScope(
      canPop: !showSettings,
      onPopInvokedWithResult: (didPop, _) {
        if (!didPop && showSettings) setState(() => showSettings = false);
      },
      child: Scaffold(
        appBar: AppBar(
          centerTitle: false,
          titleSpacing: 22,
          leading: showSettings
              ? BackButton(
                  onPressed: () => setState(() => showSettings = false),
                )
              : enrolled && current.state != TunnelState.revoked
              ? IconButton(
                  tooltip: 'Open settings',
                  icon: const Icon(Icons.menu),
                  onPressed: () => setState(() => showSettings = true),
                )
              : null,
          title: showSettings
              ? const Text(
                  'Settings',
                  style: TextStyle(fontWeight: FontWeight.w600),
                )
              : Row(
                  children: [
                    ClipRRect(
                      borderRadius: BorderRadius.circular(8),
                      child: Image.asset(
                        'assets/porthub.png',
                        width: 32,
                        height: 32,
                      ),
                    ),
                    const SizedBox(width: 10),
                    const Text(
                      'PortHub',
                      style: TextStyle(
                        fontWeight: FontWeight.w600,
                        letterSpacing: -0.6,
                      ),
                    ),
                  ],
                ),
        ),
        body: showSettings && enrolled
            ? _Settings(
                status: current,
                busy: busy,
                error: error,
                onRestart: (enabled) =>
                    run(enabled ? 'enableRestart' : 'disableRestart'),
                onHosting: (enabled) =>
                    run(enabled ? 'enableHosting' : 'disableHosting'),
                onRemove: remove,
              )
            : SafeArea(
                child: Center(
                  child: SingleChildScrollView(
                    padding: const EdgeInsets.all(24),
                    child: ConstrainedBox(
                      constraints: const BoxConstraints(maxWidth: 420),
                      child: current == null
                          ? (error == null
                                ? const CircularProgressIndicator()
                                : Column(
                                    mainAxisSize: MainAxisSize.min,
                                    children: [
                                      Text(error!),
                                      TextButton(
                                        onPressed: refresh,
                                        child: const Text('Retry'),
                                      ),
                                    ],
                                  ))
                          : !enrolled
                          ? Enrollment(
                              tunnel: widget.tunnel,
                              onEnrolled: refresh,
                            )
                          : _Connection(
                              status: current,
                              busy: busy,
                              error: error,
                              onAction: current.state == TunnelState.revoked
                                  ? remove
                                  : () => run(
                                      current.state.running
                                          ? 'disconnect'
                                          : 'connect',
                                    ),
                            ),
                    ),
                  ),
                ),
              ),
      ),
    );
  }
}

class _Settings extends StatelessWidget {
  const _Settings({
    required this.status,
    required this.busy,
    required this.error,
    required this.onRestart,
    required this.onHosting,
    required this.onRemove,
  });

  final TunnelStatus status;
  final bool busy;
  final String? error;
  final ValueChanged<bool> onRestart;
  final ValueChanged<bool> onHosting;
  final VoidCallback onRemove;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final labelStyle = theme.textTheme.titleMedium?.copyWith(
      fontSize: 16,
      fontWeight: FontWeight.w600,
    );
    final descriptionStyle = theme.textTheme.bodySmall?.copyWith(
      fontSize: 13,
      height: 1.35,
      color: colors.onSurfaceVariant,
    );
    final starting =
        status.state == TunnelState.connecting ||
        status.state == TunnelState.reconnecting;
    return SafeArea(
      top: false,
      child: Align(
        alignment: Alignment.topCenter,
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 560),
          child: ListView(
            padding: const EdgeInsets.fromLTRB(20, 12, 20, 24),
            children: [
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                child: Text(
                  'Connection',
                  style: theme.textTheme.titleSmall?.copyWith(
                    color: colors.primary,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
              Material(
                color: colors.surfaceContainer,
                borderRadius: BorderRadius.circular(16),
                clipBehavior: Clip.antiAlias,
                child: Column(
                  children: [
                    SwitchListTile.adaptive(
                      contentPadding: const EdgeInsets.symmetric(
                        horizontal: 16,
                        vertical: 8,
                      ),
                      title: Text('Reconnect after restart', style: labelStyle),
                      subtitle: Text(
                        'Resume the VPN after you unlock your phone.',
                        style: descriptionStyle,
                      ),
                      value: status.restart,
                      onChanged: busy || starting ? null : onRestart,
                    ),
                    if (status.hosting != null) ...[
                      const Divider(height: 1, indent: 16, endIndent: 16),
                      SwitchListTile.adaptive(
                        contentPadding: const EdgeInsets.symmetric(
                          horizontal: 16,
                          vertical: 8,
                        ),
                        title: Text('Serve virtual hosts', style: labelStyle),
                        subtitle: Text(
                          status.hosting! && !status.hostingActive
                              ? 'Paused. Resumes on eligible Wi-Fi.'
                              : 'Forward configured virtual hosts over Wi-Fi.',
                          style: descriptionStyle,
                        ),
                        value: status.hosting!,
                        onChanged: busy ? null : onHosting,
                      ),
                    ],
                  ],
                ),
              ),
              if (error != null)
                Padding(
                  padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                  child: Text(
                    error!,
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: colors.error,
                    ),
                  ),
                ),
              if (status.state == TunnelState.disconnected) ...[
                const SizedBox(height: 24),
                ListTile(
                  leading: Icon(Icons.delete_outline, color: colors.error),
                  title: Text(
                    'Remove network',
                    style: TextStyle(color: colors.error),
                  ),
                  enabled: !busy,
                  onTap: busy ? null : onRemove,
                ),
              ],
            ],
          ),
        ),
      ),
    );
  }
}

class _Connection extends StatelessWidget {
  const _Connection({
    required this.status,
    required this.busy,
    required this.error,
    required this.onAction,
  });
  final TunnelStatus status;
  final bool busy;
  final String? error;
  final VoidCallback onAction;
  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context), c = t.colorScheme;
    final active = status.state == TunnelState.connected;
    final revoked = status.state == TunnelState.revoked;
    final pending = status.state.running && !active;
    final color = revoked
        ? c.error
        : active
        ? (c.brightness == Brightness.dark
              ? const Color(0xff6ed9ad)
              : const Color(0xff007154))
        : c.primary;
    final label = switch (status.state) {
      TunnelState.connected => 'Connected',
      TunnelState.connecting => 'Connecting…',
      TunnelState.reconnecting => 'Reconnecting…',
      TunnelState.revoked => 'Access revoked',
      _ => 'Disconnected',
    };
    final detail =
        error ?? (status.error != null ? problem(status.error) : null);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          status.server?.replaceFirst('https://', '') ?? 'Private network',
          textAlign: TextAlign.center,
          style: t.textTheme.titleMedium?.copyWith(color: c.onSurfaceVariant),
        ),
        const SizedBox(height: 32),
        Center(
          child: Stack(
            alignment: Alignment.center,
            children: [
              AnimatedContainer(
                duration: const Duration(milliseconds: 220),
                width: 132,
                height: 132,
                decoration: BoxDecoration(
                  shape: BoxShape.circle,
                  color: color.withValues(alpha: 0.10),
                ),
                child: Icon(
                  active
                      ? Icons.verified_user_outlined
                      : revoked
                      ? Icons.block
                      : Icons.shield_outlined,
                  color: color,
                  size: 62,
                ),
              ),
              if (pending)
                const SizedBox.square(
                  dimension: 132,
                  child: CircularProgressIndicator(strokeWidth: 3),
                ),
            ],
          ),
        ),
        const SizedBox(height: 24),
        Semantics(
          liveRegion: true,
          child: Text(
            label,
            textAlign: TextAlign.center,
            style: t.textTheme.headlineMedium?.copyWith(
              fontWeight: FontWeight.w600,
              letterSpacing: -0.7,
            ),
          ),
        ),
        const SizedBox(height: 8),
        Text(
          detail ??
              (revoked
                  ? 'Ask your administrator for a new device link.'
                  : active
                  ? [
                      status.hostname,
                      status.address,
                    ].whereType<String>().join('  ·  ')
                  : pending
                  ? 'Setting up private access…'
                  : 'Connect to reach your private devices.'),
          textAlign: TextAlign.center,
          style: t.textTheme.bodyLarge?.copyWith(
            color: detail == null ? c.onSurfaceVariant : c.error,
          ),
        ),
        const SizedBox(height: 40),
        if (status.state.running)
          OutlinedButton(
            onPressed: busy ? null : onAction,
            child: Text(pending ? 'Cancel' : 'Disconnect'),
          )
        else
          FilledButton(
            onPressed: busy ? null : onAction,
            child: Text(revoked ? 'Remove network' : 'Connect'),
          ),
      ],
    );
  }
}
