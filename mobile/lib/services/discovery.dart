import 'dart:async';
import 'package:nsd/nsd.dart';

class HubDiscovery {
  static const serviceTypes = ['_zipzapper._tcp', '_localdrive._tcp'];

  Future<String?> discoverHub({Duration timeout = const Duration(seconds: 5)}) async {
    for (final serviceType in serviceTypes) {
      final url = await _discoverType(serviceType, timeout);
      if (url != null) return url;
    }
    return null;
  }

  Future<String?> _discoverType(String serviceType, Duration timeout) async {
    try {
      final discovery = await startDiscovery(serviceType);
      final completer = Completer<String?>();
      discovery.addServiceListener((service, status) {
        if (status == ServiceStatus.found && service.host != null) {
          final port = service.port ?? 5000;
          if (!completer.isCompleted) {
            completer.complete('https://${service.host}:$port');
          }
        }
      });
      Future.delayed(timeout, () {
        if (!completer.isCompleted) completer.complete(null);
        stopDiscovery(discovery);
      });
      final url = await completer.future;
      stopDiscovery(discovery);
      return url;
    } catch (_) {
      return null;
    }
  }
}
