import Flutter
import NetworkExtension

final class Phone {
    private let worker = DispatchQueue(label: "private.enroll")
    private let ext = Bundle.main.bundleIdentifier! + ".Tunnel"
    private var manager: NETunnelProviderManager?
    private var server = ""
    private var restart: Bool {
        get { UserDefaults.standard.bool(forKey: "restart") }
        set { UserDefaults.standard.set(newValue, forKey: "restart") }
    }

    private func setDemand(_ enabled: Bool, _ m: NETunnelProviderManager) {
        m.onDemandRules = enabled ? [NEOnDemandRuleConnect()] : []
        m.isOnDemandEnabled = enabled
    }

    private func save(_ m: NETunnelProviderManager, _ fail: @escaping (String)->Void, then: @escaping ()->Void) {
        m.saveToPreferences { error in
            guard error == nil else { self.manager = nil; fail("permission"); return }
            m.loadFromPreferences { error in
                guard error == nil else { self.manager = nil; fail("permission"); return }
                then()
            }
        }
    }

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
        let down: Fields = ["state":"disconnected","server":server,"restart":restart]
        let waiting: Fields = ["state":"connecting","server":server,"restart":restart]
        switch op {
        case "connect":
            let config = NETunnelProviderProtocol()
            config.providerBundleIdentifier = ext
            config.serverAddress = server
            m.protocolConfiguration = config
            m.localizedDescription = "PortHub"
            m.isEnabled = true
            setDemand(restart, m)
            save(m, fail) {
                do {
                    if m.connection.status == .disconnected { try m.connection.startVPNTunnel() }
                    result(waiting)
                } catch { fail("unavailable") }
            }
        case "enableRestart", "disableRestart":
            let enabled = op == "enableRestart"
            let active = [.connecting, .connected, .reasserting].contains(m.connection.status)
            let finish = {
                self.restart = enabled
                self.perform("status", m, result, fail)
            }
            // A saved preference on a disconnected phone must never start a VPN.
            if m.isOnDemandEnabled != (enabled && active) {
                setDemand(enabled && active, m)
                save(m, fail, then: finish)
            } else { finish() }
        case "disconnect", "forget":
            let stop = {
                m.connection.stopVPNTunnel()
                if op == "disconnect" { result(down); return }
                do {
                    try Device.remove()
                    self.restart = false
                    self.manager = nil
                    result(["state":"unregistered"])
                } catch { fail("storage") }
            }
            if m.isOnDemandEnabled {
                setDemand(false, m)
                save(m, fail, then: stop)
            } else { stop() }
        default:
            switch m.connection.status {
            case .connecting,.reasserting: result(waiting)
            case .connected:
                guard let session = m.connection as? NETunnelProviderSession else { result(down); return }
                do {
                    try session.sendProviderMessage(Data([1])) { data in
                        guard let data, let map = try? JSONSerialization.jsonObject(with: data) as? Fields else { result(waiting); return }
                        result(map.merging(["restart": self.restart]) { _, value in value })
                    }
                } catch { fail("unavailable") }
            default: result(down)
            }
        }
    }
}
