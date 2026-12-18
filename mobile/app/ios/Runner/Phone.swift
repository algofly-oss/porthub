import Flutter
import NetworkExtension

final class Phone {
    private let worker = DispatchQueue(label: "private.enroll")
    private let ext = Bundle.main.bundleIdentifier! + ".Tunnel"
    private var manager: NETunnelProviderManager?
    private var server = ""

    func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
        let fail: (String) -> Void = { result(FlutterError(code: $0, message: nil, details: nil)) }
        worker.async {
            do {
                let op = call.method
                if ["preview","cancelEnrollment","enroll"].contains(op) {
                    if op == "enroll", try Device.read() != nil { throw Device.Failure.storage }
                    let reply = core(op == "cancelEnrollment" ? "cancel" : op, call.arguments as? String ?? "")
                    if let error = reply["error"] as? String { DispatchQueue.main.async { fail(error) }; return }
                    if op == "preview" { DispatchQueue.main.async { result(reply["peer"]) }; return }
                    if let profile = reply["profile"] as? Fields { try Device.save(profile) }
                }
                guard let bytes = try Device.read(),
                      let profile = try JSONSerialization.jsonObject(with: bytes) as? Fields,
                      let host = profile["server"] as? String else {
                    DispatchQueue.main.async { result(["state":"unregistered"]) }; return
                }
                DispatchQueue.main.async {
                    self.server = host
                    if let m = self.manager { self.perform(op,m,result,fail); return }
                    NETunnelProviderManager.loadAllFromPreferences { list, error in
                        guard error == nil else { fail("permission"); return }
                        let manager = list?.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == self.ext } ?? NETunnelProviderManager()
                        self.manager = manager
                        self.perform(op, manager, result, fail)
                    }
                }
            } catch { DispatchQueue.main.async { fail("storage") } }
        }
    }

    private func perform(_ op: String, _ m: NETunnelProviderManager, _ result: @escaping FlutterResult, _ fail: @escaping (String)->Void) {
        let down = ["state":"disconnected","server":server]
        let waiting = ["state":"connecting","server":server]
        switch op {
        case "connect":
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = ext
            config.serverAddress = server
            m.protocolConfiguration = config
            m.localizedDescription = "PortHub"
            m.isEnabled = true
            m.saveToPreferences { error in
                guard error == nil else { fail("permission"); return }
                m.loadFromPreferences { error in
                    guard error == nil else { fail("permission"); return }
                    do { try m.connection.startVPNTunnel(); result(waiting) }
                    catch { fail("unavailable") }
                }
            }
        case "disconnect": m.connection.stopVPNTunnel(); result(down)
        case "forget":
            m.connection.stopVPNTunnel()
            do { try Device.remove(); manager = nil; result(["state":"unregistered"]) }
            catch { fail("storage") }
        default:
            switch m.connection.status {
            case .connecting,.reasserting: result(waiting)
            case .connected:
                guard let session = m.connection as? NETunnelProviderSession else { result(down); return }
                do {
                    try session.sendProviderMessage(Data([1])) { data in
                        guard let data, let map = try? JSONSerialization.jsonObject(with: data) as? Fields else { result(waiting); return }
                        result(map)
                    }
                } catch { fail("unavailable") }
            default: result(down)
            }
        }
    }
}
