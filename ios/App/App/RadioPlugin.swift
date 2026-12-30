import UIKit
import AVFoundation
import Capacitor

class RadioViewController: CAPBridgeViewController {
    override open func capacitorDidLoad() {
        bridge?.registerPluginInstance(RadioPlugin())
    }
}

/// When the app leaves the screen, native code takes over receiving; the web page takes it back on return.
@objc(RadioPlugin)
public class RadioPlugin: CAPPlugin, CAPBridgedPlugin {
    public let identifier = "RadioPlugin"
    public let jsName = "Radio"
    public let pluginMethods: [CAPPluginMethod] = [CAPPluginMethod(name: "sync", returnType: CAPPluginReturnPromise)]

    private var config = RadioConfig()
    private let core = RadioCore()
    private let speaker = RadioSpeaker()
    private var away = false

    override public func load() {
        core.output = speaker
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(leave), name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.addObserver(self, selector: #selector(back), name: UIApplication.willEnterForegroundNotification, object: nil)
    }

    @objc func sync(_ call: CAPPluginCall) {
        guard let json = call.getString("json"), let next = RadioConfig(json: json) else {
            call.reject("bad settings")
            return
        }
        DispatchQueue.main.async {
            self.config = next
            if self.away { self.takeOver() }
            call.resolve()
        }
    }

    @objc private func leave() {
        away = true
        takeOver()
    }

    private func takeOver() {
        guard config.enabled, !config.brokers.isEmpty else {
            release()
            return
        }
        speaker.start(config)
        core.start(config)
    }

    private func release() {
        core.stop()
        speaker.stop()
    }

    @objc private func back() {
        away = false
        release()
    }
}

/// Plays the received voice. A silent loop keeps iOS from suspending the app while nobody is talking.
final class RadioSpeaker: RadioOutput {
    private let format = AVAudioFormat(standardFormatWithSampleRate: 16000, channels: 1)!
    private let queue = DispatchQueue(label: "lasilki.speaker")
    private var engine: AVAudioEngine?
    private var silence: AVAudioPlayerNode?
    private var players: [AVAudioPlayerNode] = []
    private var assigned: [String: (player: AVAudioPlayerNode, voice: RadioVoice)] = [:]
    private var config = RadioConfig()
    private var next = 0
    private var observers: [NSObjectProtocol] = []

    func start(_ config: RadioConfig) {
        queue.async {
            self.config = config
            if self.engine == nil { self.build() }
            if self.observers.isEmpty { self.watch() }
        }
    }

    func stop() {
        queue.async {
            self.observers.forEach { NotificationCenter.default.removeObserver($0) }
            self.observers = []
            if self.engine == nil { return }
            self.tearDown()
            try? AVAudioSession.sharedInstance().setActive(false, options: .notifyOthersOnDeactivation)
        }
    }

    private func build() {
        do {
            let session = AVAudioSession.sharedInstance()
            try session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
            try session.setActive(true)
            let engine = AVAudioEngine()
            let quiet = AVAudioPlayerNode()
            let voices = (0..<4).map { _ in AVAudioPlayerNode() }
            for node in [quiet] + voices {
                engine.attach(node)
                engine.connect(node, to: engine.mainMixerNode, format: format)
            }
            try engine.start()
            if let empty = buffer([Float](repeating: 0, count: 16000)) {
                quiet.scheduleBuffer(empty, at: nil, options: .loops, completionHandler: nil)
                quiet.play()
            }
            voices.forEach { $0.play() }
            self.engine = engine; silence = quiet; players = voices; assigned = [:]
        } catch {
            NSLog("lasilki: cannot start audio: \(error)")
            tearDown()
        }
    }

    private func tearDown() {
        silence?.stop()
        players.forEach { $0.stop() }
        engine?.stop()
        engine = nil; silence = nil; players = []; assigned = [:]
    }

    /// A phone call or another app can take the audio away; take it back when they finish.
    private func watch() {
        let restart: (Notification) -> Void = { [weak self] note in
            if let type = note.userInfo?[AVAudioSessionInterruptionTypeKey] as? UInt,
               type == AVAudioSession.InterruptionType.began.rawValue { return }
            self?.queue.asyncAfter(deadline: .now() + 0.5) {
                guard let me = self, !me.observers.isEmpty else { return }
                me.tearDown(); me.build()
            }
        }
        let center = NotificationCenter.default
        observers = [
            center.addObserver(forName: AVAudioSession.interruptionNotification, object: nil, queue: nil, using: restart),
            center.addObserver(forName: AVAudioSession.mediaServicesWereResetNotification, object: nil, queue: nil, using: restart)
        ]
    }

    private func buffer(_ samples: [Float]) -> AVAudioPCMBuffer? {
        guard !samples.isEmpty, let b = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(samples.count)),
              let channel = b.floatChannelData?[0] else { return nil }
        b.frameLength = AVAudioFrameCount(samples.count)
        for (i, v) in samples.enumerated() { channel[i] = v }
        return b
    }

    private func play(_ samples: [Float], on player: AVAudioPlayerNode) {
        if let b = buffer(samples) { player.scheduleBuffer(b, completionHandler: nil) }
    }

    func talkStart(_ key: String) {
        queue.async {
            if self.engine?.isRunning != true { self.tearDown(); self.build() }
            if self.players.isEmpty { return }
            let player = self.players[self.next % self.players.count]
            self.next += 1
            player.volume = self.config.volume
            self.assigned[key] = (player, RadioVoice())
            self.play(self.config.openSound, on: player)
            self.play([Float](repeating: 0, count: 3200), on: player)   // 0.2 s cushion against network jitter
        }
    }

    func talk(_ key: String, _ samples: [Float]) {
        queue.async {
            guard var entry = self.assigned[key] else { return }
            let out = self.config.fx ? entry.voice.process(samples) : samples
            self.assigned[key] = entry
            self.play(out, on: entry.player)
        }
    }

    func talkEnd(_ key: String) {
        queue.async {
            guard let entry = self.assigned.removeValue(forKey: key) else { return }
            self.play(self.config.closeSound, on: entry.player)
        }
    }
}
