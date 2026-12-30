// The receive side of the walkie-talkie, in native code, so it keeps working while iOS suspends the web page.
// Same wire format as www/app.js: AES-GCM sealed packets over MQTT-over-WebSocket, IMA ADPCM at 16 kHz.
import Foundation
import CryptoKit

struct RadioConfig {
    var enabled = false
    var brokers: [URL] = []
    var root = "wt1", code = "", name = ""
    var publicKey = Data()
    var volume: Float = 1
    var fx = true
    var rooms: [String: SymmetricKey] = [:]           // topic -> key
    var people: [Data: (code: String, key: SymmetricKey)] = [:]   // their public key -> who
    var openSound: [Float] = [], closeSound: [Float] = []

    init() {}
    init?(json: String) {
        guard let data = json.data(using: .utf8),
              let d = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else { return nil }
        enabled = d["enabled"] as? Bool ?? false
        brokers = (d["brokers"] as? [String] ?? []).compactMap { URL(string: $0) }
        root = d["root"] as? String ?? "wt1"
        code = d["code"] as? String ?? ""
        name = d["name"] as? String ?? ""
        publicKey = Data(base64Encoded: d["pk"] as? String ?? "") ?? Data()
        volume = Float(d["volume"] as? Double ?? 1)
        fx = d["fx"] as? Bool ?? true
        for r in d["rooms"] as? [[String: Any]] ?? [] {
            if let t = r["topic"] as? String, let k = Data(base64Encoded: r["key"] as? String ?? ""), k.count == 32 {
                rooms[t] = SymmetricKey(data: k)
            }
        }
        for p in d["people"] as? [[String: Any]] ?? [] {
            if let c = p["code"] as? String, let pk = Data(base64Encoded: p["pk"] as? String ?? ""),
               let k = Data(base64Encoded: p["key"] as? String ?? ""), k.count == 32 {
                people[pk] = (c, SymmetricKey(data: k))
            }
        }
        openSound = RadioConfig.pcm(d["open"] as? String)
        closeSound = RadioConfig.pcm(d["close"] as? String)
    }

    private static func pcm(_ base64: String?) -> [Float] {
        guard let b = base64, let d = Data(base64Encoded: b) else { return [] }
        let bytes = [UInt8](d)
        return stride(from: 0, to: bytes.count - 1, by: 2).map {
            Float(Int16(bitPattern: UInt16(bytes[$0]) | UInt16(bytes[$0 + 1]) << 8)) / 32768
        }
    }
}

enum ADPCM {
    static let steps: [Int] = [7,8,9,10,11,12,13,14,16,17,19,21,23,25,28,31,34,37,41,45,50,55,60,66,73,80,88,97,107,118,130,143,157,173,190,209,230,253,279,307,337,371,408,449,494,544,598,658,724,796,876,963,1060,1166,1282,1411,1552,1707,1878,2066,2272,2499,2749,3024,3327,3660,4026,4428,4871,5358,5894,6484,7132,7845,8630,9493,10442,11487,12635,13899,15289,16818,18500,20350,22385,24623,27086,29794,32767]
    static let index = [-1, -1, -1, -1, 2, 4, 6, 8]

    static func decode(_ data: [UInt8]) -> [Float] {
        if data.count < 4 || data.count > 8192 { return [] }
        var p = Int(Int16(bitPattern: UInt16(data[0]) << 8 | UInt16(data[1])))
        var i = min(88, Int(data[2]))
        var out = [Float](repeating: 0, count: (data.count - 3) * 2)
        for n in 0..<out.count {
            let nib = Int(data[3 + (n >> 1)] >> ((n & 1) == 1 ? 4 : 0)) & 15
            let s = steps[i]
            var d = s >> 3
            if nib & 4 != 0 { d += s }
            if nib & 2 != 0 { d += s >> 1 }
            if nib & 1 != 0 { d += s >> 2 }
            p = max(-32768, min(32767, p + (nib & 8 != 0 ? -d : d)))
            i = max(0, min(88, i + index[nib & 7]))
            out[n] = Float(p) / 32768
        }
        return out
    }
}

/// Narrow band and a little overdrive, so voices sound like a radio.
struct RadioVoice {
    private var lastIn: Float = 0, high: Float = 0, low: Float = 0, low2: Float = 0
    mutating func process(_ samples: [Float]) -> [Float] {
        samples.map { x in
            high = 0.87 * (high + x - lastIn)      // about 380 Hz high pass at 16 kHz
            lastIn = x
            low += 0.68 * (high - low)             // about 2.9 kHz low pass
            low2 += 0.68 * (low - low2)
            return tanhf(low2 * 2.6) / tanhf(2.6)
        }
    }
}

protocol RadioOutput: AnyObject {
    func talkStart(_ key: String)
    func talk(_ key: String, _ samples: [Float])
    func talkEnd(_ key: String)
}

final class RadioCore {
    private let queue = DispatchQueue(label: "lasilki.radio")
    private var config = RadioConfig()
    private var links: [RadioLink] = []
    private var running = false
    private var timer: DispatchSourceTimer?
    private var ticks = 0
    private var seen: [String] = []
    private var seenSet = Set<String>()
    private var talkers: [String: DispatchWorkItem] = [:]
    weak var output: RadioOutput?
    var onLinksReady: ((Int) -> Void)?
    var maxAge: Double = 10 * 60 * 1000

    func start(_ config: RadioConfig) {
        queue.async {
            self.stopNow()
            self.config = config
            self.running = true
            self.links = config.brokers.map { RadioLink(url: $0, core: self, queue: self.queue) }
            self.links.forEach { $0.connect() }
            let t = DispatchSource.makeTimerSource(queue: self.queue)
            t.schedule(deadline: .now() + 10, repeating: 10)
            t.setEventHandler { [weak self] in self?.tick() }
            t.resume()
            self.timer = t
        }
    }

    func stop() { queue.async { self.stopNow() } }

    private func stopNow() {
        running = false
        timer?.cancel(); timer = nil
        links.forEach { $0.close() }
        links = []
        talkers.values.forEach { $0.cancel() }
        talkers = [:]
    }

    private func tick() {
        ticks += 1
        links.forEach { $0.tick() }
        if ticks % 2 == 0 { for topic in config.rooms.keys { sendRoom(topic, "here") } }
    }

    var topics: [String] { ["\(config.root)/d/\(config.code)"] + config.rooms.keys.sorted() }

    func linkReady(_ link: RadioLink) {
        for topic in config.rooms.keys { sendRoom(topic, "here") }
        onLinksReady?(links.filter { $0.ready }.count)
    }

    var isRunning: Bool { running }

    // MARK: packets

    private func pack(_ header: [String: Any]) -> Data {
        let h = (try? JSONSerialization.data(withJSONObject: header)) ?? Data()
        var out = Data([UInt8(h.count >> 8), UInt8(h.count & 255)])
        out.append(h)
        return out
    }

    private func now() -> Double { (Date().timeIntervalSince1970 * 1000).rounded() }

    private func publish(_ topic: String, _ payload: Data) {
        links.forEach { $0.publish(topic, payload) }
    }

    private func sendRoom(_ topic: String, _ type: String) {
        guard let key = config.rooms[topic],
              let sealed = try? AES.GCM.seal(pack(["t": type, "from": config.code, "name": config.name, "ts": now()]), using: key).combined else { return }
        publish(topic, Data([2]) + sealed)
    }

    private func sendDirect(to code: String, _ key: SymmetricKey, _ type: String) {
        guard let sealed = try? AES.GCM.seal(pack(["t": type, "name": config.name, "ts": now()]), using: key).combined else { return }
        publish("\(config.root)/d/\(code)", Data([1]) + config.publicKey + sealed)
    }

    private func open(_ sealed: Data, _ key: SymmetricKey) -> (header: [String: Any], audio: [UInt8])? {
        guard let box = try? AES.GCM.SealedBox(combined: sealed), let plain = try? AES.GCM.open(box, using: key) else { return nil }
        let b = [UInt8](plain)
        if b.count < 2 { return nil }
        let n = Int(b[0]) << 8 | Int(b[1])
        if b.count < 2 + n { return nil }
        guard let h = (try? JSONSerialization.jsonObject(with: Data(b[2..<(2 + n)]))) as? [String: Any] else { return nil }
        return (h, Array(b[(2 + n)...]))
    }

    /// The same packet arrives once per connection; keep the first.
    private func duplicate(_ topic: String, _ payload: Data) -> Bool {
        let key = topic + "|" + payload.suffix(16).base64EncodedString()
        if seenSet.contains(key) { return true }
        seenSet.insert(key); seen.append(key)
        if seen.count > 600 { seenSet.remove(seen.removeFirst()) }
        return false
    }

    func received(_ topic: String, _ payload: Data) {
        let parts = topic.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        if !running || parts.count < 3 || parts[0] != config.root || payload.count < 29 || duplicate(topic, payload) { return }
        let bytes = Data(payload)   // re-index from zero
        if parts[1] == "c" || parts[1] == "g" {
            guard bytes[0] == 2, let key = config.rooms[topic], let m = open(bytes.subdata(in: 1..<bytes.count), key),
                  let from = m.header["from"] as? String, from != config.code, fresh(m.header) else { return }
            let talker = "\(topic):\(from):\(m.header["id"] as? String ?? "")"
            switch m.header["t"] as? String {
            case "a": audio(talker, m.audio)
            case "e": end(talker)
            case "who": sendRoom(topic, "here")
            default: break
            }
        } else if parts[1] == "d" {
            guard bytes[0] == 1, bytes.count > 94 else { return }
            let pk = bytes.subdata(in: 1..<66)
            guard let person = config.people[pk], let m = open(bytes.subdata(in: 66..<bytes.count), person.key), fresh(m.header) else { return }
            let talker = "p:\(person.code):\(m.header["id"] as? String ?? "")"
            switch m.header["t"] as? String {
            case "a": audio(talker, m.audio)
            case "e": end(talker)
            case "ping": sendDirect(to: person.code, person.key, "pong")
            default: break
            }
        }
    }

    private func fresh(_ header: [String: Any]) -> Bool {
        guard let ts = header["ts"] as? Double else { return false }
        return abs(now() - ts) < maxAge
    }

    private func audio(_ talker: String, _ data: [UInt8]) {
        let samples = ADPCM.decode(data)
        if samples.isEmpty { return }
        if talkers[talker] == nil { output?.talkStart(talker) }
        talkers[talker]?.cancel()
        let timeout = DispatchWorkItem { [weak self] in self?.end(talker) }
        talkers[talker] = timeout
        queue.asyncAfter(deadline: .now() + 1.5, execute: timeout)
        output?.talk(talker, samples)
    }

    private func end(_ talker: String) {
        guard let timeout = talkers.removeValue(forKey: talker) else { return }
        timeout.cancel()
        output?.talkEnd(talker)
    }
}

/// One MQTT 3.1.1 connection over a WebSocket. Reconnects by itself.
final class RadioLink {
    private let url: URL
    private weak var core: RadioCore?
    private let queue: DispatchQueue
    private var session: URLSession?
    private var task: URLSessionWebSocketTask?
    private var buffer: [UInt8] = []
    private var heard = Date()
    private var closed = false
    private(set) var ready = false

    init(url: URL, core: RadioCore, queue: DispatchQueue) {
        self.url = url; self.core = core; self.queue = queue
    }

    func connect() {
        if closed { return }
        let session = URLSession(configuration: .ephemeral)
        let task = session.webSocketTask(with: url, protocols: ["mqtt"])
        self.session = session; self.task = task
        buffer = []; ready = false; heard = Date()
        task.resume()
        let id = "wt_bg_" + String(UInt64.random(in: 0..<UInt64.max), radix: 16)
        send(0x10, string("MQTT") + [4, 2, 0, 60] + string(id))
        receive(task)
    }

    func close() {
        closed = true; ready = false
        task?.cancel(with: .goingAway, reason: nil)
        session?.invalidateAndCancel()
        task = nil; session = nil
    }

    private func retry(_ failed: URLSessionWebSocketTask) {
        if closed || failed !== task { return }
        ready = false
        failed.cancel()
        session?.invalidateAndCancel()
        task = nil; session = nil
        queue.asyncAfter(deadline: .now() + 3) { [weak self] in
            if let me = self, me.task == nil { me.connect() }
        }
    }

    func tick() {
        guard let task = task else { return }
        if Date().timeIntervalSince(heard) > 75 { retry(task) } else { send(0xC0, []) }
    }

    func publish(_ topic: String, _ payload: Data) {
        if ready { send(0x30, string(topic) + [UInt8](payload)) }
    }

    private func string(_ s: String) -> [UInt8] {
        let b = [UInt8](s.utf8)
        return [UInt8(b.count >> 8), UInt8(b.count & 255)] + b
    }

    private func send(_ head: UInt8, _ body: [UInt8]) {
        guard let task = task else { return }
        var packet: [UInt8] = [head]
        var n = body.count
        repeat {
            var b = UInt8(n & 127); n >>= 7
            if n > 0 { b |= 128 }
            packet.append(b)
        } while n > 0
        packet += body
        task.send(.data(Data(packet))) { [weak self] error in
            if error != nil { self?.queue.async { self?.retry(task) } }
        }
    }

    private func receive(_ task: URLSessionWebSocketTask) {
        task.receive { [weak self] result in
            guard let me = self else { return }
            me.queue.async {
                if me.closed || task !== me.task { return }
                switch result {
                case .success(let message):
                    if case .data(let data) = message { me.feed([UInt8](data)) }
                    me.receive(task)
                case .failure:
                    me.retry(task)
                }
            }
        }
    }

    private func feed(_ data: [UInt8]) {
        heard = Date()
        buffer += data
        while buffer.count >= 2 {
            var length = 0, shift = 0, i = 1, whole = false
            while i < buffer.count && shift < 28 {
                let b = buffer[i]; i += 1
                length |= Int(b & 127) << shift; shift += 7
                if b & 128 == 0 { whole = true; break }
            }
            if length > 262_144 { buffer = []; if let t = task { retry(t) }; return }
            if !whole || i + length > buffer.count { return }
            let head = buffer[0], body = Array(buffer[i..<(i + length)])
            buffer.removeFirst(i + length)
            handle(head, body)
        }
    }

    private func handle(_ head: UInt8, _ body: [UInt8]) {
        switch head >> 4 {
        case 2:   // CONNACK
            guard body.count >= 2, body[1] == 0, let core = core else { return }
            var sub: [UInt8] = [0, 1]
            for topic in core.topics { sub += string(topic) + [0] }
            send(0x82, sub)
        case 9:   // SUBACK
            ready = true
            core?.linkReady(self)
        case 3:   // PUBLISH
            if body.count < 2 { return }
            let n = Int(body[0]) << 8 | Int(body[1])
            var at = 2 + n
            if (head >> 1) & 3 > 0 { at += 2 }
            if body.count < at { return }
            guard let topic = String(bytes: body[2..<(2 + n)], encoding: .utf8) else { return }
            core?.received(topic, Data(body[at...]))
        default:
            break
        }
    }
}
