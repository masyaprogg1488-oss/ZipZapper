import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:nsd/nsd.dart';

class HubDiscovery {
  static const defaultPort = 47821;
  static const scanPorts = [47821, 5000];
  static const serviceTypes = ['_zipzapper._tcp', '_localdrive._tcp'];

  Future<String?> discoverHub({Duration timeout = const Duration(seconds: 4)}) async {
    for (final serviceType in serviceTypes) {
      final url = await _discoverType(serviceType, timeout);
      if (url != null) return url;
    }
    return _scanLocalSubnet();
  }

  Future<String?> _discoverType(String serviceType, Duration timeout) async {
    try {
      final discovery = await startDiscovery(serviceType);
      final completer = Completer<String?>();
      discovery.addServiceListener((service, status) {
        if (status == ServiceStatus.found && service.host != null) {
          final port = service.port ?? defaultPort;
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

  Future<String?> _scanLocalSubnet() async {
    try {
      final ifaces = await NetworkInterface.list(type: InternetAddressType.IPv4);
      String? subnet;
      for (final iface in ifaces) {
        for (final addr in iface.addresses) {
          if (!addr.isLoopback && !addr.address.startsWith('169.254.')) {
            final p = addr.address.split('.');
            if (p.length == 4) {
              subnet = '${p[0]}.${p[1]}.${p[2]}';
              break;
            }
          }
        }
        if (subnet != null) break;
      }
      if (subnet == null) return null;
      const batch = 32;
      for (var base = 1; base <= 254; base += batch) {
        final end = (base + batch - 1) > 254 ? 254 : (base + batch - 1);
        final futures = <Future<String?>>[];
        for (var i = base; i <= end; i++) {
          futures.add(_probeIp('$subnet.$i'));
        }
        final results = await Future.wait(futures);
        for (final hit in results) {
          if (hit != null) return hit;
        }
      }
    } catch (_) {}
    return null;
  }

  Future<String?> _probeIp(String ip) async {
    for (final port in scanPorts) {
      try {
        final sock = await Socket.connect(ip, port, timeout: const Duration(milliseconds: 260));
        await sock.close();
        final ok = await _verifyIdentity('https://$ip:$port');
        if (ok) return 'https://$ip:$port';
      } catch (_) {}
    }
    return null;
  }

  Future<bool> _verifyIdentity(String baseUrl) async {
    final cli = HttpClient()
      ..connectionTimeout = const Duration(seconds: 2)
      ..badCertificateCallback = (_, __, ___) => true;
    try {
      final req = await cli.getUrl(Uri.parse('$baseUrl/api/hub/identity'));
      final res = await req.close();
      if (res.statusCode != 200) return false;
      final body = await res.transform(utf8.decoder).join();
      final j = jsonDecode(body) as Map<String, dynamic>;
      return j['engine'] == 'zipzapper-vault';
    } catch (_) {
      return false;
    } finally {
      cli.close(force: true);
    }
  }
}
