import NetworkExtension
import Network

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let queue = DispatchQueue(label: "private.tunnel")
    private var timer: DispatchSourceTimer?
    private var monitor: NWPathMonitor?
    private var startReply: ((Error?) -> Void)?
    private var settingsKey = ""
    private var applying = false
    private var count = 0
    private var status: Fields = ["state":"connecting"]
    private var generation = 0

    override func startTunnel(options: [String:NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        queue.async { [self] in
            self.startReply = completionHandler
            let monitor = NWPathMonitor()
            self.monitor = monitor
            monitor.pathUpdateHandler = { [weak self] path in
                guard let self, self.monitor != nil else { return }
                self.status = ["state":"reconnecting"]
                _ = core("stop")
                guard path.status == .satisfied else { return }
                guard let data = try? Device.read(), let raw = String(data:data, encoding:.utf8) else {
                    self.fail(); return
                }
                _ = core("start", "\n" + raw)
            }
            monitor.start(queue:self.queue)
            let timer = DispatchSource.makeTimerSource(queue:self.queue)
            self.timer = timer
            timer.schedule(deadline:.now(),repeating:.milliseconds(15),leeway:.milliseconds(3))
            timer.setEventHandler { [weak self] in self?.tick() }
            timer.resume()
            let id = self.generation
            self.queue.asyncAfter(deadline:.now()+25) {
                if self.generation == id && self.startReply != nil { self.fail() }
            }
        }
    }

    private func tick() {
        guard timer != nil else { return }
        count += 1
        if count % 20 == 0 && !applying {
            let next = core("status")
            if next["state"] as? String == "revoked" {
                status = next
                fail()
                return
            }
            guard next["state"] as? String == "connected",
                  let address = next["address"] as? String, let dns = next["dns"] as? String,
                  let routes = next["routes"] as? [String], let zones = next["zones"] as? [String] else {
                status = ["state":"reconnecting"]; return
            }
            let key = ([address,dns] + routes + zones).joined(separator:"/")
            if key != settingsKey {
                applying = true
                let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress:"192.0.2.1")
                let mask = "255.255.255.255"
                let ipv4 = NEIPv4Settings(addresses:[address],subnetMasks:[mask])
                ipv4.includedRoutes = (routes + [dns]).map { NEIPv4Route(destinationAddress:$0,subnetMask:mask) }
                settings.ipv4Settings = ipv4
                let resolver = NEDNSSettings(servers:[dns])
                resolver.matchDomains = zones
                resolver.matchDomainsNoSearch = true
                settings.dnsSettings = resolver
                settings.mtu = 1380
                let id = generation
                setTunnelNetworkSettings(settings) { error in
                    self.queue.async {
                        guard self.generation == id else { return }
                        self.applying = false
                        guard error == nil else { self.fail(); return }
                        self.settingsKey = key
                        self.status = next
                        if let reply = self.startReply {
                            self.startReply = nil
                            reply(nil)
                            self.readPackets(id)
                        }
                    }
                }
            } else { status = next }
        }
        guard status["state"] as? String == "connected" else { return }
        var packets = [Data]()
        var buf = [UInt8](repeating:0,count:1380)
        for _ in 0..<64 {
            let n = ph_recv(&buf,1380)
            if n == 0 { break }
            packets.append(Data(buf.prefix(n)))
        }
        if !packets.isEmpty { packetFlow.writePackets(packets,withProtocols:Array(repeating:NSNumber(value:AF_INET),count:packets.count)) }
    }

    private func readPackets(_ id:Int) {
        packetFlow.readPackets { packets, _ in
            self.queue.async {
                guard self.generation == id else { return }
                if self.status["state"] as? String == "connected" {
                    for packet in packets where !packet.isEmpty {
                        packet.withUnsafeBytes { bytes in ph_send(bytes.bindMemory(to:UInt8.self).baseAddress,bytes.count) }
                    }
                }
                self.readPackets(id)
            }
        }
    }
    private func finish() {
        generation += 1
        monitor?.cancel(); monitor = nil
        timer?.cancel(); timer = nil
        settingsKey = ""; applying = false
        _ = core("stop")
    }
    private func fail() {
        let error = NSError(domain:"PortHub",code:1)
        finish()
        if let reply = startReply { startReply = nil; reply(error) }
        else { cancelTunnelWithError(error) }
    }
    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        queue.async {
            self.finish()
            self.startReply?(NSError(domain:"PortHub",code:2)); self.startReply = nil
            completionHandler()
        }
    }
    override func handleAppMessage(_ messageData:Data, completionHandler:((Data?)->Void)?) {
        queue.async { completionHandler?(try? JSONSerialization.data(withJSONObject:self.status)) }
    }
}
