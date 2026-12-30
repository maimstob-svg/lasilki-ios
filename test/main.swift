// Runs the iPhone receiver core on a Mac against local relays.
import Foundation

final class Count: RadioOutput {
    var samples = 0, starts = 0, ends = 0
    var peak: Float = 0
    func talkStart(_ key: String) { starts += 1 }
    func talk(_ key: String, _ data: [Float]) { samples += data.count; peak = max(peak, data.map { abs($0) }.max() ?? 0) }
    func talkEnd(_ key: String) { ends += 1 }
}

let json = try String(contentsOfFile: CommandLine.arguments[1], encoding: .utf8)
guard let config = RadioConfig(json: json) else { fatalError("bad config") }
let count = Count()
let core = RadioCore()
core.output = count
core.maxAge = 1e13          // the recorded packets are old
var announced = false
core.onLinksReady = { n in
    if n == config.brokers.count && !announced { announced = true; print("READY"); fflush(stdout) }
}
print("sounds \(config.openSound.count) \(config.closeSound.count)")
core.start(config)
DispatchQueue.global().async {
    _ = readLine()
    print("RESULT {\"samples\":\(count.samples),\"starts\":\(count.starts),\"ends\":\(count.ends),\"peak\":\(count.peak)}")
    fflush(stdout)
    exit(0)
}
dispatchMain()
