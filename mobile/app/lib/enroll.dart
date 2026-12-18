import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:mobile_scanner/mobile_scanner.dart';

import 'tunnel.dart' show installer, problem, Tunnel;

class Enrollment extends StatefulWidget {
  const Enrollment({super.key, required this.tunnel, required this.onEnrolled});
  final Tunnel tunnel;
  final VoidCallback onEnrolled;
  @override
  State<Enrollment> createState() => _EnrollmentState();
}

class _EnrollmentState extends State<Enrollment> {
  final input = TextEditingController();
  String? error;
  bool busy = false;

  @override
  void dispose() {
    input.dispose();
    super.dispose();
  }

  Future<bool> confirm(String title, String message, String action) async =>
      await showDialog<bool>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: Text(message),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context, false),
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(context, true),
              child: Text(action),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> submit(String value) async {
    if (busy) return;
    final link = installer(value.trim());
    input.clear();
    if (link == null) {
      setState(() => error = problem('invalid'));
      return;
    }
    setState(() {
      busy = true;
      error = null;
    });
    try {
      if (!await confirm(
            'Review server',
            'Continue only if you recognize this PortHub server.\n\n${link.authority}',
            'Continue',
          ) ||
          !mounted) {
        return;
      }
      final peer = await widget.tunnel.preview(link.toString());
      if (!mounted) return;
      if (!await confirm(
        'Add this phone?',
        '${link.authority}\n\nWorkspace ending in ${peer.substring(18, 24)}\nDevice ending in ${peer.substring(43)}',
        'Add phone',
      )) {
        await widget.tunnel.run('cancelEnrollment');
        return;
      }
      if (!mounted) return;
      await widget.tunnel.run('enroll');
      if (mounted) widget.onEnrolled();
    } catch (e) {
      if (mounted) {
        setState(() => error = problem(e is PlatformException ? e.code : null));
      }
    } finally {
      if (mounted) setState(() => busy = false);
    }
  }

  Future<void> scan() async {
    final link = await Navigator.of(context)
        .push<String>(MaterialPageRoute(builder: (_) => const _Scanner()));
    if (link != null && mounted) await submit(link);
  }

  @override
  Widget build(BuildContext context) {
    final t = Theme.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Align(
          alignment: Alignment.centerLeft,
          child: Icon(
            Icons.phonelink_lock_outlined,
            size: 48,
            color: t.colorScheme.primary,
          ),
        ),
        const SizedBox(height: 24),
        Text('Add this phone', style: t.textTheme.headlineLarge),
        const SizedBox(height: 10),
        Text(
          'Scan the device QR code in PortHub or paste your private enrollment link.',
          style: t.textTheme.bodyLarge?.copyWith(
            color: t.colorScheme.onSurfaceVariant,
          ),
        ),
        const SizedBox(height: 32),
        FilledButton.icon(
          onPressed: busy ? null : scan,
          icon: const Icon(Icons.qr_code_scanner),
          label: const Text('Scan QR code'),
        ),
        const SizedBox(height: 24),
        TextField(
          controller: input,
          enabled: !busy,
          keyboardType: TextInputType.url,
          autocorrect: false,
          enableSuggestions: false,
          obscureText: true,
          onSubmitted: submit,
          textInputAction: TextInputAction.done,
          decoration: InputDecoration(
            labelText: 'Device link',
            border: const OutlineInputBorder(),
            errorText: error,
            errorMaxLines: 4,
          ),
        ),
        const SizedBox(height: 12),
        OutlinedButton(
          onPressed: busy ? null : () => submit(input.text),
          child: Text(busy ? 'Checking device…' : 'Use link'),
        ),
      ],
    );
  }
}

class _Scanner extends StatefulWidget {
  const _Scanner();
  @override
  State<_Scanner> createState() => _ScannerState();
}

class _ScannerState extends State<_Scanner> {
  bool completed = false;
  @override
  Widget build(BuildContext context) => Scaffold(
    appBar: AppBar(title: const Text('Scan device code')),
    body: MobileScanner(
      errorBuilder: (context, error) => Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                'Camera unavailable. Allow camera access in Settings or use your device link.',
              ),
              TextButton(
                onPressed: () => Navigator.maybePop(context),
                child: const Text('Use link'),
              ),
            ],
          ),
        ),
      ),
      onDetect: (capture) {
        if (completed ||
            !mounted ||
            ModalRoute.of(context)?.isCurrent != true) {
          return;
        }
        for (final barcode in capture.barcodes) {
          if (barcode.format == BarcodeFormat.qrCode &&
              barcode.rawValue != null) {
            completed = true;
            Navigator.pop(context, barcode.rawValue);
            break;
          }
        }
      },
    ),
  );
}
