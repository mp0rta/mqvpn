// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors
// Foundation-only cases shared by run-host-tests.sh (via main.swift) and
// run-pure-tests.sh (via pure_main.swift); must compile on Linux.
import Foundation

/// Returns the failure count. check() is nested so it cannot collide with
/// main.swift's global check() when both files are in one module.
func runPureCases() -> Int {
    var failures = 0
    func check(_ cond: Bool, _ msg: String) { if !cond { failures += 1; print("FAIL: \(msg)") } }

    check(1 + 1 == 2, "harness sanity")

    // ServerAddressField
    for (text, h, p) in [
        ("example.net", "example.net", 443),
        ("example.net:8443", "example.net", 8443),
        ("fd00::1", "fd00::1", 443),
        ("[fd00::1]", "fd00::1", 443),
        ("[fd00::1]:8443", "fd00::1", 8443),
        (" example.net:443 ", "example.net", 443),
    ] {
        let r = ServerAddressField.parse(text)
        check(r?.host == h && r?.port == p, "address parse \(text)")
        let f = r.map { ServerAddressField.format(host: $0.host, port: $0.port) } ?? ""
        let r2 = ServerAddressField.parse(f)
        check(r2?.host == h && r2?.port == p, "address round-trip \(text)")
    }
    check(ServerAddressField.format(host: "203.0.113.10", port: 443) == "203.0.113.10:443", "format v4")
    check(ServerAddressField.format(host: "fd00::1", port: 8443) == "[fd00::1]:8443", "format v6")
    for t in ["", "  ", "[fd00::1", "example.net:0", "example.net:65536", "example.net:", ":443",
              "a b", "[fd00::1]x", "[example]:1", "1:2:xyz", "example.net:123456"] {
        check(ServerAddressField.parse(t) == nil, "address reject \(t)")
    }

    // TunnelPolicies
    do {
        let d = SplitSettings(providerConfiguration: [:])
        check(d.scheduler == nil && !d.redundantEnabled && d.redundantPorts.isEmpty && !d.redundantPortsMalformed, "split defaults")
        check(d.choice == .throughput, "legacy choice throughput")
        check(SplitSettings(providerConfiguration: nil) == d, "split nil dict")
        let legacy: [String: Any] = ["serverHost": "h", "reorderEnabled": NSNumber(value: true)]
        let ls = SplitSettings(providerConfiguration: legacy)
        var out: [String: Any] = [:]
        ls.merged(into: &out)
        check(out["scheduler"] == nil, "legacy nil scheduler stays absent")
        check(ls.tapped(.throughput).scheduler == .wlb, "tap throughput writes wlb")
        let pr = ProtectionSettings(providerConfiguration: legacy)
        check(!pr.killSwitch && pr.autoReconnect, "protection defaults")
        let pp = PathPolicy(providerConfiguration: legacy)
        check(pp.wifi && pp.cellular && pp.anyEnabled, "path defaults")
        check(pp.backup == [.cellular], "backup defaults to cellular")
        var kp = PathPolicy()
        kp[.wifi] = false
        check(kp == PathPolicy(wifi: false, cellular: true) && kp.enabledKinds == [.cellular] && kp[.cellular], "policy subscript")
        check(PathPolicy().enabledKinds == TransportKind.allCases, "enabledKinds in primary order")
        for raw in [2, 3, -1, Int(Int32.max) + 1] {
            check(SplitSettings(providerConfiguration: ["scheduler": NSNumber(value: raw)]).scheduler == nil, "scheduler \(raw) rejected")
        }
        check(SplitSettings(providerConfiguration: ["scheduler": NSNumber(value: 0)]).scheduler == .minrtt, "scheduler minrtt read")
        check(SplitSettings(providerConfiguration: ["scheduler": NSNumber(value: 4)]).scheduler == .failover, "scheduler failover read")
        check(SplitSettings(providerConfiguration: ["scheduler": NSNumber(value: 4)]).usesBackupPaths, "failover uses backup paths")
        for raw in [0, 1] {
            check(!SplitSettings(providerConfiguration: ["scheduler": NSNumber(value: raw)]).usesBackupPaths, "scheduler \(raw) has no backup paths")
        }
        check(!ls.usesBackupPaths, "legacy has no backup paths")
        var merged: [String: Any] = [:]
        for section: ProviderConfigSection in [ProtectionSettings(killSwitch: true), PathPolicy(wifi: false, cellular: true)] {
            section.merged(into: &merged)
        }
        check(merged.count == 5 && ProtectionSettings(providerConfiguration: merged).killSwitch, "sections merge into one dict")
        for (w, c, any) in [(true, true, true), (true, false, true), (false, true, true), (false, false, false)] {
            check(PathPolicy(wifi: w, cellular: c).anyEnabled == any, "anyEnabled \(w) \(c)")
        }
        // read matrix
        func ch(_ s: Scheduler?, _ r: Bool) -> SplitChoice {
            SplitSettings(scheduler: s, redundantEnabled: r, redundantPorts: [], redundantPortsMalformed: false).choice
        }
        check(ch(.wlb, false) == .throughput, "choice wlb")
        check(ch(.minrtt, false) == .lowLatency, "choice minrtt")
        check(ch(nil, false) == .throughput, "choice nil")
        check(ch(.wlb, true) == .redundant && ch(.minrtt, true) == .redundant && ch(nil, true) == .redundant, "choice redundant")
        check(ch(.failover, false) == .backup, "choice failover")
        // write matrix; ports kept
        let base = SplitSettings(scheduler: nil, redundantEnabled: false, redundantPorts: [4200], redundantPortsMalformed: false)
        let t1 = base.tapped(.throughput), t2 = base.tapped(.lowLatency), t3 = base.tapped(.redundant)
        let t4 = base.tapped(.backup)
        check(t4.scheduler == .failover && !t4.redundantEnabled, "tap backup")
        check(t1.scheduler == .wlb && !t1.redundantEnabled, "tap throughput")
        check(t2.scheduler == .minrtt && !t2.redundantEnabled, "tap lowLatency")
        check(t3.scheduler == .minrtt && t3.redundantEnabled, "tap redundant")
        check(t1.redundantPorts == [4200] && t2.redundantPorts == [4200] && t3.redundantPorts == [4200], "tap keeps ports")
        // round trip
        for s in [base, t1, t2, t3, t4] {
            var m: [String: Any] = [:]
            s.merged(into: &m)
            check(SplitSettings(providerConfiguration: m) == s, "split round-trip")
        }
        var m0: [String: Any] = [:]
        base.merged(into: &m0)
        check(m0["scheduler"] == nil, "nil scheduler omitted")
        var mk: [String: Any] = [:]
        ProtectionSettings(killSwitch: true, autoReconnect: false).merged(into: &mk)
        PathPolicy(wifi: false, cellular: true).merged(into: &mk)
        check(ProtectionSettings(providerConfiguration: mk) == ProtectionSettings(killSwitch: true, autoReconnect: false), "protection round-trip")
        check(PathPolicy(providerConfiguration: mk) == PathPolicy(wifi: false, cellular: true), "path round-trip")
        check(!PacketSizeSettings(providerConfiguration: legacy).pmtud, "pmtud defaults off")
        check(PacketSizeSettings(providerConfiguration: PacketSizeSettings(pmtud: true).toProviderConfiguration()).pmtud, "pmtud round-trip")
        check(!PacketSizeSettings(providerConfiguration: ["pmtud": NSNumber(value: 1)]).pmtud, "pmtud must be a bool")
        check(mk["pathWifi"] != nil && mk["pathCellular"] != nil && mk["pathBackup"] != nil && mk["killSwitch"] != nil && mk["autoReconnect"] != nil, "policy keys")
        for b: Set<TransportKind> in [[.wifi], [], [.wifi, .cellular]] {
            var bk: [String: Any] = [:]
            PathPolicy(backup: b).merged(into: &bk)
            check(PathPolicy(providerConfiguration: bk).backup == b, "backup round-trip \(b.count)")
        }
        var bo: [String: Any] = [:]
        PathPolicy(backup: [.wifi, .cellular]).merged(into: &bo)
        check(bo["pathBackup"] as? [String] == ["cellular", "wifi"], "backup written sorted")
        check(PathPolicy(providerConfiguration: ["pathBackup": ["wifi", "nope"]]).backup == [.wifi], "unknown backup kind dropped")
        check(PathPolicy(providerConfiguration: ["pathBackup": 3]).backup == [.cellular], "malformed backup reads default")
        // malformed ports
        let bad: [[Any]] = [[NSNumber(value: true)], [NSNumber(value: 0)], [NSNumber(value: 65536)],
                            [NSNumber(value: 80), "x"], [NSNumber(value: 1.5)],
                            (1...17).map { NSNumber(value: $0) }]
        for b in bad {
            check(SplitSettings(providerConfiguration: ["redundantPorts": b]).redundantPortsMalformed, "malformed ports \(b)")
        }
        check(SplitSettings(providerConfiguration: ["redundantPorts": "80"]).redundantPortsMalformed, "ports not array")
        let badDict: [String: Any] = ["redundantPorts": [NSNumber(value: 0)]]
        var saved = badDict
        SplitSettings(providerConfiguration: badDict).tapped(.throughput).merged(into: &saved)
        check(SplitSettings(providerConfiguration: saved).redundantPortsMalformed, "malformed ports survive save")
        check(SplitSettings(providerConfiguration: saved).scheduler == .wlb, "save still writes scheduler")
        let okp = SplitSettings(providerConfiguration: ["redundantPorts": [NSNumber(value: 80), NSNumber(value: 443)]])
        check(!okp.redundantPortsMalformed && okp.redundantPorts == [80, 443], "valid ports")
        // parse
        check(SplitSettings.parseRedundantPorts("") == [] && SplitSettings.parseRedundantPorts("  ") == [], "blank ports")
        check(SplitSettings.parseRedundantPorts(" 4200, 9000 ") == [4200, 9000], "parse ports")
        check(SplitSettings.parseRedundantPorts(String(repeating: "4200,", count: 15) + "4200") == [4200], "16 dup ok")
        for v in ["abc", "0", "65536", "80,,81", "80,x", "80,", "-1",
                  (1...17).map(String.init).joined(separator: ","),
                  String(repeating: "1", count: 255)] {
            check(SplitSettings.parseRedundantPorts(v) == nil, "reject ports \(v)")
        }
    }

    // MARK: snapshot v2 wire / SampleRing / SampleCursor
    do {
        func mk(_ seq: UInt64, tx: UInt64 = 0) -> TunnelSample {
            TunnelSample(seq: seq, wallMs: seq, monoMs: seq, paths: [SamplePath(name: "en0", txBytes: tx, rxBytes: tx)],
                         bytesTx: tx, bytesRx: tx, dgramSent: 0, dgramLost: 0, delivered: 0,
                         gapCount: 0, gapFilled: 0, gapTimeout: 0, ackDemote: 0, residenceBuckets: [1, 2])
        }
        let big = UInt64.max
        var snap = TunnelSnapshot(timestamp: 1, clientState: 2, connectedSince: nil, paths: [],
                                  seq: big, reorderConfigured: true,
                                  reorder: ReorderStatsSnapshot(delivered: big, gapCount: 1, gapFilled: 2, gapTimeout: 3, ackDemote: 4,
                                                                residenceBuckets: [big]),
                                  tunnel: TunnelInfoSnapshot(assignedIp: "10.0.0.2", assignedIp6: nil, mtu: 1280, serverScheduler: 1, requestedScheduler: nil),
                                  stats: StatsSnapshot(bytesTx: big, bytesRx: big, dgramSent: big, dgramLost: big, srttMs: 1.5),
                                  samples: [mk(big, tx: big)], bootId: big)
        if let d = try? ProviderMessage.decode(try! ProviderMessage.encode(snap)) {
            check(d.samples == snap.samples && d.samples[0].bytesTx == big && d.bootId == big, "v2 UInt64.max samples")
            check(d.stats == snap.stats && d.tunnel == snap.tunnel, "v2 tunnel/stats round-trip")
            check(d.reorder == snap.reorder && d.reorder?.residenceBuckets == [big], "v2 reorder buckets")
        } else { check(false, "v2 round-trip decode") }
        snap = TunnelSnapshot(timestamp: 1, clientState: 2, connectedSince: nil, paths: [])
        check(snap.samples.isEmpty && snap.bootId == 0, "v2 init defaults")

        // request codec
        check(SnapshotRequest.encode(cursor: nil).isEmpty, "req nil -> empty")
        check(SnapshotRequest.decode(Data()) == nil, "req empty -> nil")
        check(SnapshotRequest.decode(Data("garbage".utf8)) == nil, "req garbage -> nil")
        let rd = SnapshotRequest.decode(SnapshotRequest.encode(cursor: (sinceSeq: big, bootId: 7)))
        check(rd?.sinceSeq == big && rd?.bootId == 7, "req round-trip")

        // ring
        let ring = SampleRing()
        check(ring.since(nil).isEmpty && ring.since(5).isEmpty, "ring empty")
        for i in 1...40 { ring.append(mk(UInt64(i))) }
        check(ring.since(nil).count == 31 && ring.since(nil).first?.seq == 10, "ring keeps last 31")
        check(ring.since(35).map { $0.seq } == [36, 37, 38, 39, 40], "ring since mid")
        check(ring.since(40).isEmpty, "ring since newest")
        check(ring.since(41).count == 31, "ring since ahead -> all (restart)")
        check(ring.since(9).count == 31, "ring since oldest-1 contiguous")
        check(ring.since(8).count == 31, "ring since older than oldest-1 -> all")
        ring.clear()
        check(ring.since(nil).isEmpty, "ring clear")

        // provider rule: bootId mismatch -> full ring
        for i in 1...5 { ring.append(mk(UInt64(i))) }
        func provider(_ req: (sinceSeq: UInt64, bootId: UInt64)?, boot: UInt64) -> [TunnelSample] {
            guard let r = req, r.bootId == boot else { return ring.since(nil) }
            return ring.since(r.sinceSeq)
        }
        check(provider((sinceSeq: 4, bootId: 9), boot: 9).map { $0.seq } == [5], "provider matching boot filters")
        check(provider((sinceSeq: 4, bootId: 8), boot: 9).count == 5, "provider boot mismatch -> full")
        check(provider(nil, boot: 9).count == 5, "provider nil -> full")

        // cursor
        var cur = SampleCursor()
        check(cur.request == nil, "cursor initial request nil")
        var r = cur.accept(bootId: 1, samples: [mk(1), mk(2)])
        check(r.reset && r.fresh.count == 2, "cursor first accept resets")
        check(cur.request?.sinceSeq == 2 && cur.request?.bootId == 1, "cursor request after accept")
        r = cur.accept(bootId: 1, samples: [mk(1), mk(2)])
        check(!r.reset && r.fresh.isEmpty, "cursor dedup")
        r = cur.accept(bootId: 1, samples: [mk(2), mk(3)])
        check(!r.reset && r.fresh.map { $0.seq } == [3] && cur.request?.sinceSeq == 3, "cursor overlap")
        r = cur.accept(bootId: 2, samples: [mk(1)])
        check(r.reset && r.fresh.count == 1 && cur.request?.sinceSeq == 1 && cur.request?.bootId == 2, "cursor bootId change resets")
        r = cur.accept(bootId: 2, samples: [])
        check(!r.reset && r.fresh.isEmpty && cur.request?.sinceSeq == 1, "cursor empty keeps position")
    }

    // MARK: BandwidthHistory (ports of BandwidthHistoryTest.kt, 11 cases)
    do {
        func p(_ n: String, _ tx: UInt64, _ rx: UInt64) -> (name: String, tx: UInt64, rx: UInt64) { (n, tx, rx) }
        let sec: UInt64 = 1000
        func tick(_ h: BandwidthHistory, _ ps: [(name: String, tx: UInt64, rx: UInt64)], _ mono: UInt64) {
            h.onTick(paths: ps, monoMs: mono, wallMs: Int64(mono))
        }
        var h = BandwidthHistory()
        tick(h, [p("wlan0", 1000, 2000)], sec)
        check(h.samples.count == 1 && h.samples.last!.dlBps == 0 && h.samples.last!.ulBps == 0
              && h.samples.last!.perPathUl["wlan0"] == 0 && h.samples.last!.wallMs == 1000, "bw first tick baseline")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 0, 0)], sec)
        tick(h, [p("wlan0", 1000, 250)], 2 * sec)
        var s = h.samples.last!
        check(s.perPathUl["wlan0"] == 8000 && s.perPathDl["wlan0"] == 2000 && s.ulBps == 8000 && s.dlBps == 2000, "bw delta bps")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 0, 0)], sec)
        tick(h, [p("wlan0", 2500, 0)], 3 * sec)
        check(h.samples.last!.perPathUl["wlan0"] == 10000, "bw longer elapsed scales")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 0, 0), p("rmnet0", 0, 0)], sec)
        tick(h, [p("wlan0", 1250, 0), p("rmnet0", 250, 0)], 2 * sec)
        s = h.samples.last!
        check(s.perPathUl["wlan0"] == 10000 && s.perPathUl["rmnet0"] == 2000 && s.ulBps == 12000, "bw total sums paths")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 100, 0), p("wlan0", 200, 0)], sec)
        tick(h, [p("wlan0", 600, 0), p("wlan0", 325, 0)], 2 * sec)
        check(h.samples.last!.perPathUl["wlan0"] == 5000, "bw duplicate ifaces summed")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 9999, 0)], sec)
        tick(h, [p("wlan0", 10, 0)], 2 * sec)
        check(h.samples.last!.perPathUl["wlan0"] == 0, "bw regression re-baselines")
        tick(h, [p("wlan0", 1260, 0)], 3 * sec)
        check(h.samples.last!.perPathUl["wlan0"] == 10000, "bw new baseline used")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 1000, 0)], sec)
        tick(h, [], 2 * sec)
        check(h.samples.last!.perPathUl.isEmpty && h.samples.last!.perPathDl.isEmpty, "bw vanished iface empty")
        tick(h, [p("wlan0", 9_000_000, 0)], 3 * sec)
        check(h.samples.last!.perPathUl["wlan0"] == 0, "bw reappear restarts at zero")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 0, 0)], sec)
        tick(h, [p("wlan0", 999_999, 0)], sec)
        check(h.samples.count == 1 && h.samples.last!.ulBps == 0, "bw non-positive elapsed ignored")

        h = BandwidthHistory(windowMs: 3000)
        for i in 1...5 { tick(h, [p("wlan0", UInt64(i) * 100, 0)], UInt64(i) * sec) }
        tick(h, [p("wlan0", 600, 0)], 6 * sec)
        check(h.samples.map { $0.wallMs } == [3000, 4000, 5000, 6000], "bw samples expire by timestamp")

        h = BandwidthHistory()
        tick(h, [p("wlan0", 500, 500)], sec)
        tick(h, [p("wlan0", 1750, 10)], 2 * sec)
        check(h.samples.last!.dlBps == 0 && h.samples.last!.ulBps == 10000, "bw separate baselines")

        h = BandwidthHistory(windowMs: 1500)
        tick(h, [p("wlan0", 0, 0)], sec)
        tick(h, [p("wlan0", 0, 0), p("rmnet0", 0, 0)], 2 * sec)
        check(h.slots["wlan0"] == 0 && h.slots["rmnet0"] == 1, "bw slots first-seen order")
        tick(h, [p("rmnet0", 0, 0)], 3 * sec)
        tick(h, [p("rmnet0", 0, 0)], 4 * sec)
        check(h.slots["rmnet0"] == 1, "bw slots stable across scroll")
        h.clear()
        check(h.slots.isEmpty, "bw clear empties slots")
        tick(h, [p("rmnet0", 500, 0)], 5 * sec)
        check(h.samples.last!.ulBps == 0 && h.slots["rmnet0"] == 0, "bw after clear restarts")
    }

    // MARK: ReorderHistory + DgramLossWindow (ports of ReorderHistoryTest.kt, 14 cases)
    do {
        func bk(_ at: (Int, UInt64)...) -> [UInt64] {
            var l = [UInt64](repeating: 0, count: 12)
            for (i, v) in at { l[i] = v }
            return l
        }
        func tick(_ h: ReorderHistory, delivered: UInt64 = 0, gapCount: UInt64 = 0, filled: UInt64 = 0,
                  timeout: UInt64 = 0, b: [UInt64]? = nil, _ ms: Int64) {
            h.onTick(delivered: delivered, gapCount: gapCount, gapFilled: filled, gapTimeout: timeout,
                     ackDemote: 0, buckets: b ?? bk(), wallMs: ms)
        }
        func near(_ a: Double?, _ b: Double) -> Bool { a != nil && abs(a! - b) < 1e-9 }

        var h = ReorderHistory()
        tick(h, delivered: 100, 1000)
        check(h.samples.isEmpty, "rh first tick no sample")

        h = ReorderHistory()
        tick(h, filled: 10, timeout: 1, 1000)
        tick(h, filled: 15, timeout: 3, 2000)
        check(h.samples.count == 1 && near(h.samples[0].recoveredPerSec, 5) && near(h.samples[0].lostPerSec, 2)
              && h.samples[0].wallMs == 2000, "rh per-second deltas")

        h = ReorderHistory()
        tick(h, filled: 0, 1000)
        tick(h, filled: 30, 4000)
        check(near(h.samples.first?.recoveredPerSec, 10), "rh late tick real elapsed")

        h = ReorderHistory()
        tick(h, delivered: 500, filled: 50, 1000)
        tick(h, delivered: 10, filled: 2, 2000)
        check(h.samples.isEmpty, "rh reset no sample")
        tick(h, delivered: 20, filled: 4, 3000)
        check(h.samples.count == 1 && near(h.samples[0].recoveredPerSec, 2), "rh after reset rate")

        h = ReorderHistory()
        tick(h, delivered: 100, gapCount: 9, 1000)
        tick(h, delivered: 900, gapCount: 1, 2000)
        check(h.samples.isEmpty, "rh gapCount decrease re-baselines")

        h = ReorderHistory()
        tick(h, delivered: 100, b: bk((3, 10), (4, 10)), 1000)
        tick(h, delivered: 900, b: bk((3, 50), (4, 9)), 2000)
        check(h.samples.isEmpty, "rh one bucket decrease re-baselines")

        h = ReorderHistory()
        tick(h, b: bk((0, 5)), 1000)
        tick(h, b: bk((0, 500)), 2000)
        check(h.samples.count == 1 && h.samples[0].p50Ms == nil && h.samples[0].p99Ms == nil, "rh bucket0 only nil percentiles")

        h = ReorderHistory()
        tick(h, b: bk((0, 1000)), 1000)
        tick(h, b: bk((0, 2000), (1, 50), (2, 40), (3, 10)), 2000)
        check(near(h.samples.first?.p50Ms, 1.0) && near(h.samples.first?.p99Ms, 3.8), "rh percentiles interpolate")

        h = ReorderHistory()
        tick(h, 1000)
        tick(h, b: bk((1, 90), (11, 10)), 2000)
        check(h.samples.first?.p99Ms == Double.infinity && (h.samples.first?.p50Ms ?? 9) < 1.0 + 1e-9, "rh overflow bucket infinity")

        h = ReorderHistory()
        tick(h, filled: 1, b: [], 1000)
        tick(h, filled: 3, b: [], 2000)
        check(h.samples.count == 1 && near(h.samples[0].recoveredPerSec, 2) && h.samples[0].p50Ms == nil
              && h.samples[0].p99Ms == nil, "rh empty buckets nil percentiles")

        h = ReorderHistory(windowMs: 3000)
        tick(h, 0)
        for t in 1...5 { tick(h, filled: UInt64(t), Int64(t) * 1000) }
        check(h.samples.map { $0.wallMs } == [2000, 3000, 4000, 5000], "rh samples expire")

        h = ReorderHistory()
        tick(h, filled: 5, 1000)
        h.clear()
        tick(h, filled: 50, 2000)
        check(h.samples.isEmpty, "rh clear forgets baseline")

        var w = DgramLossWindow()
        check(w.onTick(sent: 100, lost: 1, wallMs: 1000) == nil, "dg first nil")
        check(w.onTick(sent: 100, lost: 1, wallMs: 2000) == nil, "dg no sends nil")
        check(near(w.onTick(sent: 200, lost: 11, wallMs: 3000), 0.1), "dg delta ratio")

        w = DgramLossWindow(windowMs: 2000)
        _ = w.onTick(sent: 0, lost: 0, wallMs: 0)
        _ = w.onTick(sent: 100, lost: 50, wallMs: 1000)
        check(near(w.onTick(sent: 300, lost: 50, wallMs: 4000), 0.0), "dg window drops old points")
        check(w.onTick(sent: 10, lost: 0, wallMs: 5000) == nil, "dg reset nil")
        check(near(w.onTick(sent: 20, lost: 5, wallMs: 6000), 0.5), "dg after reset")
    }

    do { // ChartGeometry + BandwidthFormat (port of ChartGeometryTest / BandwidthFormatTest)
        let now: Int64 = 100_000
        func nr(_ a: Double, _ b: Double) -> Bool { abs(a - b) < 0.01 }
        func bw(_ ms: Int64, _ dl: Double, _ ul: Double, wl: Double? = nil) -> BandwidthSample {
            BandwidthSample(wallMs: ms, dlBps: dl, ulBps: ul,
                            perPathDl: wl != nil ? ["wlan0": wl!, "rmnet0": dl - wl!] : ["rmnet0": dl],
                            perPathUl: ["wlan0": ul])
        }
        func rs(_ ms: Int64, _ rec: Double, _ lost: Double, _ p50: Double?, _ p99: Double?) -> ReorderSample {
            ReorderSample(wallMs: ms, recoveredPerSec: rec, lostPerSec: lost, p50Ms: p50, p99Ms: p99)
        }

        var c = rateChart(samples: [bw(70_000, 1_000_000, 0), bw(85_000, 4_000_000, 500_000, wl: 1_000_000), bw(100_000, 0, 0)],
                          slots: ["wlan0": 0, "rmnet0": 1], dir: .down, nowMs: now, w: 300, h: 100)
        check(c.yMaxLabel == "5 Mbps", "cg rate label")
        check(c.total.count == 5, "cg rate total count")
        if c.total.count == 5, let p0 = c.total[0], let p2 = c.total[2], let p4 = c.total[4] {
            check(nr(p0.x, 0) && nr(p2.x, 150) && nr(p4.x, 300), "cg rate x")
            check(nr(p2.y, 20) && nr(p4.y, 100), "cg rate y")
        } else { check(false, "cg rate points present") }
        check(c.gridYs == [0, 50, 100], "cg grid")
        check(c.series.count == 2, "cg series count")
        if c.series.count == 2, c.series[0].count > 2 {
            check(c.series[0][0] == nil && c.series[0][2] != nil, "cg series gap")
        } else { check(false, "cg series shape") }
        check(rateLegend(samples: [bw(100_000, 1_000_000, 0)], slots: ["wlan0": 0], dir: .down, nowMs: now).map(\.label)
              == ["total", "wlan0"], "cg legend total")

        c = rateChart(samples: [bw(100_000, 9_000_000, 20_000)], slots: ["wlan0": 0], dir: .up, nowMs: now, w: 300, h: 100)
        check(c.yMaxLabel == "20 Kbps", "cg upload fields")

        c = rateChart(samples: [bw(60_000, 1, 1), bw(100_000, 1, 1)], slots: [:], dir: .down, nowMs: now, w: 300, h: 100)
        check(c.total.count == 1, "cg window drop")

        var wb = waitBars(samples: [rs(98_000, 0, 0, 4, 8), rs(99_000, 0, 0, nil, nil), rs(100_000, 0, 0, 4, 8)],
                          nowMs: now, w: 300, h: 100)
        check(wb.yMaxLabel == "10 ms" && wb.bars.count == 3, "cg wait label/count")
        if wb.bars.count == 3 {
            check(wb.bars[1].h0 == nil && wb.bars[1].h1 == nil, "cg null percentile empty")
            check(nr(wb.bars[0].h0 ?? -1, 40) && nr(wb.bars[0].h1 ?? -1, 80), "cg wait heights")
        }

        wb = waitBars(samples: [rs(90_000, 0, 0, 1, 2), rs(100_000, 0, 0, 1, 2)], nowMs: now, w: 300, h: 100)
        check(wb.bars.count == 2 && nr(wb.bars[0].x, 200) && nr(wb.bars[1].x, 300), "cg missing tick spacing")

        wb = waitBars(samples: [rs(100_000, 0, 0, 1, .infinity)], nowMs: now, w: 300, h: 100)
        check(wb.yMaxLabel == "1000 ms" && waitLegend(samples: [rs(100_000, 0, 0, 1, .infinity)], nowMs: now)[1].valueText == ">512 ms", "cg overflow")

        let rb = reorderBars(samples: [rs(100_000, 6, 2, nil, nil), rs(99_000, 1, 0, nil, nil)], nowMs: now, w: 300, h: 80)
        check(rb.yMaxLabel == "8/s" && rb.bars.count == 2, "cg reorder label")
        if rb.bars.count == 2 { check(nr(rb.bars[0].greenH, 60) && nr(rb.bars[0].redH, 20), "cg reorder heights") }

        func rate(_ gap: Int64) -> [ChartPoint?] {
            rateChart(samples: [bw(100_000 - gap, 1, 1), bw(100_000, 1, 1)], slots: [:], dir: .down,
                      nowMs: now, w: 300, h: 100).total
        }
        check(rate(2_000).count == 3 && rate(2_000)[1] == nil, "cg missed tick breaks")
        check(rate(1_400).count == 2, "cg jitter keeps line")

        check(ceilNice(0) == 10_000 && ceilNice(9_999) == 10_000 && ceilNice(10_000) == 10_000, "bf ceil floor")
        check(ceilNice(10_001) == 20_000 && ceilNice(20_001) == 50_000 && ceilNice(50_001) == 100_000, "bf ceil ladder")
        check(ceilNice(42_100_000) == 50_000_000 && ceilNice(1_500_000_000) == 2_000_000_000, "bf ceil big")
        check(formatBps(0) == "0" && formatBps(750) == "750 bps" && formatBps(1_000) == "1 Kbps", "bf fmt small")
        check(formatBps(12_500) == "12.5 Kbps" && formatBps(250_000) == "250 Kbps", "bf fmt K")
        check(formatBps(42_100_000) == "42.1 Mbps" && formatBps(1_500_000_000) == "1.5 Gbps", "bf fmt M/G")
    }

    do { // Derive port (DeriveTest.kt + SchedulerStatusTest.kt + view-state matrix)
        var v = statusLine(.connected, elapsed: "00:12:41")
        check(v.title == "Connected" && v.sub == "Protected · 00:12:41" && v.tone == .ok && !v.pulsing, "dv connected")
        v = statusLine(.connected, elapsed: nil)
        check(v.sub == "Protected · 00:00", "dv connected nil elapsed")
        v = statusLine(.disconnected, elapsed: nil)
        check(v.title == "Not Connected" && v.sub == "Tap the button to connect and protect your traffic" && !v.pulsing, "dv disconnected")
        for s in [VpnViewState.connecting, .reconnecting] {
            v = statusLine(s, elapsed: nil)
            check(v.title == "Connecting…" && v.sub == "Contacting server…" && v.pulsing && v.tone == .muted, "dv pulse \(s)")
        }
        v = statusLine(.error("PSK authentication failed"), elapsed: nil)
        check(v.title == "Not Connected" && v.sub == "PSK authentication failed" && v.tone == .warn, "dv error")

        check(deriveViewState(neStatus: 2, clientState: nil, surfacedError: nil) == .connecting, "vs connecting")
        check(deriveViewState(neStatus: 4, clientState: nil, surfacedError: nil) == .reconnecting, "vs reasserting")
        check(deriveViewState(neStatus: 3, clientState: 5, surfacedError: nil) == .reconnecting, "vs connected+reconnecting")
        check(deriveViewState(neStatus: 3, clientState: 3, surfacedError: "x") == .connected, "vs connected")
        check(deriveViewState(neStatus: 3, clientState: nil, surfacedError: nil) == .connected, "vs connected nil")
        for n in [0, 1, 5, 9] {
            check(deriveViewState(neStatus: n, clientState: nil, surfacedError: nil) == .disconnected, "vs disc \(n)")
            check(deriveViewState(neStatus: n, clientState: nil, surfacedError: "boom") == .error("boom"), "vs err \(n)")
        }

        func p(_ i: String, _ st: Int32 = 1, _ k: TransportKind? = nil) -> LivePath { LivePath(iface: i, status: st, kind: k) }
        let smp = BandwidthSample(wallMs: 0, dlBps: 0, ulBps: 0,
                                  perPathDl: ["en0": 40_000_000, "pdp_ip0": 10_000_000, "utun9": 99_000_000],
                                  perPathUl: ["en0": 5_000_000])
        let cards = pathCards(paths: [p("en0", 1, .wifi), p("pdp_ip0", 3, .cellular), p("utun9")], available: [.wifi, .cellular], sample: smp)
        check(cards.map { $0.kind } == [.wifi, .cellular] && cards.map { $0.name } == ["Wi-Fi", "Cellular"], "pc order/names")
        check(cards.map { $0.available } == [true, true] && cards.map { $0.active } == [true, false], "pc avail/active")
        check(cards.map { $0.connected } == [true, true], "pc standby backup is connected")
        check(cards[0].rateBps == 40_000_000 && cards[0].barFraction == 1 && cards[1].barFraction == 0.25, "pc rate/bar")
        check(cards[0].sub == "en0" && cards[1].sub == "May use mobile data", "pc subs")
        let un = pathCards(paths: [], available: [.wifi], sample: nil)
        check(un[1].sub == "Not connected" && !un[1].available, "pc unavailable sub")
        check(un.allSatisfy { $0.rateBps == 0 && $0.barFraction == 0 }, "pc no sample")
        check(pathCards(paths: [], available: [.wifi], sample: nil)[0].sub == "Ready", "pc ready")
        let uc = usingCounts(cards: cards)
        check(uc.n == 2 && uc.m == 2, "using counts \(uc)")
        // Wi-Fi failed (degraded): the standby cellular backup carries the traffic and stays listed.
        let failed = pathCards(paths: [p("en0", 2, .wifi), p("pdp_ip0", 3, .cellular)], available: [.wifi, .cellular], sample: smp)
        let fc = usingCounts(cards: failed)
        check(failed.map { $0.connected } == [false, true] && fc.n == 1 && fc.m == 1, "using counts after failover \(fc)")
        // failoverBanner (Android DeriveTest)
        let wifiUp = [p("en0", 1, .wifi), p("pdp_ip0", 3, .cellular)]
        let wifiGone = [p("en0", 4, .wifi), p("pdp_ip0", 3, .cellular)]   // a removed path lingers as closed
        let lostB = failoverBanner(prev: wifiUp, next: wifiGone, wasActive: [.wifi], backup: true, current: nil)
        check(lostB == BannerView(text: "Wi-Fi lost — traffic continues on Cellular.", tone: .warn), "banner lost primary")
        check(failoverBanner(prev: wifiGone, next: wifiGone, wasActive: [.wifi], backup: true, current: lostB) == lostB, "banner kept")
        check(failoverBanner(prev: wifiGone, next: wifiUp, wasActive: [.wifi], backup: true, current: lostB) == nil, "banner cleared on return")
        check(failoverBanner(prev: wifiGone, next: [p("en0", 4, .wifi), p("pdp_ip0", 4, .cellular)], wasActive: [.wifi], backup: true, current: lostB) == nil, "banner cleared when the backup goes too")
        check(failoverBanner(prev: wifiUp, next: [p("en0", 1, .wifi)], wasActive: [.wifi], backup: true, current: nil) == nil, "banner backup lost")
        let share = [p("en0", 1, .wifi), p("pdp_ip0", 1, .cellular)]
        let shareDown = [p("en0", 2, .wifi), p("pdp_ip0", 1, .cellular)]
        check(failoverBanner(prev: share, next: shareDown, wasActive: [.wifi, .cellular], backup: false, current: nil)?.tone == .warn, "banner lost sharing")
        check(failoverBanner(prev: shareDown, next: share, wasActive: [.wifi, .cellular], backup: false, current: nil)
            == BannerView(text: "Wi-Fi is back — sharing traffic across both connections again.", tone: .ok), "banner back")
        check(failoverBanner(prev: [], next: share, wasActive: [.wifi, .cellular], backup: false, current: nil)?.text
            == "Wi-Fi and Cellular are back — sharing traffic across both connections again.", "banner plural back")
        check(failoverBanner(prev: share, next: [], wasActive: [.wifi, .cellular], backup: false, current: lostB) == nil, "banner none remaining")
        check(failoverBanner(prev: [p("en0", 0, .wifi)], next: share, wasActive: [], backup: false, current: nil) == nil, "banner fresh connect")
        let both = PathPolicy(wifi: true, cellular: true)
        check(both.setting(.wifi, on: false) == PathPolicy(wifi: false, cellular: true), "policy wifi off")
        check(PathPolicy(wifi: false, cellular: true).setting(.cellular, on: false) == nil, "policy refuses last off")
        check(PathPolicy(wifi: false, cellular: true).setting(.wifi, on: true) == both, "policy wifi back on")
        check(both.role(.cellular) == .backup && both.role(.wifi) == .use, "role by backup membership")
        check(PathPolicy(wifi: false, cellular: true, backup: [.wifi]).role(.wifi) == .off, "role off wins")
        check(both.setting(.cellular, role: .use) == PathPolicy(wifi: true, cellular: true, backup: []), "role use leaves the backups")
        check(both.setting(.wifi, role: .backup) == PathPolicy(wifi: true, cellular: true, backup: [.wifi, .cellular]), "role backup joins the backups")
        check(both.setting(.cellular, role: .off) == PathPolicy(wifi: true, cellular: false, backup: [.cellular]), "role off keeps the backups")
        check(PathPolicy(wifi: true, cellular: false).setting(.wifi, role: .off) == nil, "role refuses last off")
        check(PathPolicy(wifi: false, cellular: true).setting(.wifi, role: .backup) == PathPolicy(wifi: true, cellular: true, backup: [.wifi, .cellular]), "role backup turns it on")

        check(fmtMbps(46_300_000) == "46.3" && fmtMbps(123_400_000) == "123", "dv fmtMbps")
        check(fmtDownloadRate(46_300_000) == "↓ 46.3 Mbps" && fmtDownloadRate(0) == "↓ 0.0 Mbps", "dv download rate label")
        check(fmtElapsed(761) == "12:41" && fmtElapsed(3600) == "1:00:00" && fmtElapsed(45) == "00:45", "dv fmtElapsed")
        check(fmtBytes(999_000_000) == "999 MB" && fmtBytes(1_000_000_000) == "1.00 GB" && fmtBytes(2_345_000_000) == "2.35 GB", "dv fmtBytes")

        check(serverSchedulerLine(requested: nil, server: nil) == nil, "ss none")
        check(serverSchedulerLine(requested: 1, server: nil) == "Server scheduler: unknown (the server does not report it)", "ss unknown")
        check(serverSchedulerLine(requested: nil, server: 0) == "Server scheduler: minrtt", "ss minrtt")
        check(serverSchedulerLine(requested: nil, server: 3) == "Server scheduler: wlb_udp_pin", "ss pin")
        check(serverSchedulerLine(requested: 1, server: 1) == "Server scheduler: wlb", "ss equal")
        check(serverSchedulerLine(requested: 1, server: 2) == "Server scheduler: backup_fec (your setting wlb is not applied — the server's backup_fec cannot be switched)", "ss fec")
        check(serverSchedulerLine(requested: 1, server: 0) == "Server scheduler: minrtt (your setting wlb is not applied — check AllowClientScheduler on the server)", "ss allow")
        check(!schedulerApplied(requested: nil, server: 0) && schedulerApplied(requested: 1, server: 1) && !schedulerApplied(requested: 1, server: 0) && !schedulerApplied(requested: 1, server: nil), "ss applied")
    }

    // TunnelSessionCoordinator reconnectEnabled
    do {
        typealias C = TunnelSessionCoordinator<Int>
        func established(_ reconnect: Bool) -> C {
            var c = C(reconnectEnabled: reconnect)
            _ = c.handle(.configReady(1)); _ = c.handle(.settingsApplied(nil))
            return c
        }
        // regression pins (reconnectEnabled defaults to true)
        var t = established(true)
        check(t.handle(.closed(reason: -10)) == [.enterReasserting] && t.phase == .reasserting, "coord on: -10 reasserts")
        var d = C()
        _ = d.handle(.configReady(1)); _ = d.handle(.settingsApplied(nil))
        check(d.handle(.closed(reason: -6)) == [.enterReasserting], "coord default: -6 reasserts")
        var s = C()
        check(s.handle(.closed(reason: -6)) == [.failStart(.core(-6))], "coord on: -6 during start fails start")
        // reconnect off
        var f = established(false)
        check(f.handle(.closed(reason: -10)) == [.cancelTunnel(.core(-10))] && f.phase == .terminal, "coord off: -10 terminal")
        var g = C(reconnectEnabled: false)
        check(g.handle(.closed(reason: -6)) == [.failStart(.core(-6))] && g.phase == .terminal, "coord off: -6 during start failStart")
        var h = established(false)
        check(h.handle(.closed(reason: -4)) == [.cancelTunnel(.core(-4))] && h.phase == .terminal, "coord off: -4 terminal")
    }

    // TunnelSessionCoordinator holdOnFailure (kill switch)
    do {
        typealias C = TunnelSessionCoordinator<Int>
        func held() -> C {
            var c = C(reconnectEnabled: true, holdOnFailure: true)
            _ = c.handle(.configReady(1)); _ = c.handle(.settingsApplied(nil))
            return c
        }
        var a = held()
        check(a.handle(.closed(reason: -5)) == [.enterReasserting] && a.phase == .reasserting, "hold: auth close holds")
        check(a.handle(.closed(reason: -4)) == [] && a.phase == .reasserting, "hold: second fatal close stays held")
        check(a.handle(.configReady(2)) == [.applySettings(2)], "hold: a later connection applies")
        check(a.handle(.settingsApplied(nil)) == [.tunActive, .exitReasserting] && a.phase == .established, "hold: recovers")
        var b = held()
        check(b.handle(.startFailed(code: -1)) == [.enterReasserting] && b.phase == .reasserting, "hold: local failure holds")
        check(b.handle(.stopRequested) == [] && b.phase == .terminal, "hold: stop ends it")
        var c = held()
        _ = c.handle(.closed(reason: -10)); _ = c.handle(.configReady(2)); _ = c.handle(.configReady(3))
        check(c.handle(.settingsApplied(NSError(domain: "t", code: 1))) == [.applySettings(3)] && c.phase == .reasserting,
              "hold: failed apply while reasserting retries the queued config")
        check(c.handle(.settingsApplied(nil)) == [.tunActive, .exitReasserting], "hold: retried config recovers")
        var d = held()
        _ = d.handle(.configReady(2))
        check(d.handle(.settingsApplied(NSError(domain: "t", code: 1))) == [.enterReasserting] && d.phase == .reasserting,
              "hold: failed apply holds")
        check(d.handle(.settingsApplied(nil)) == [], "hold: no apply left in flight")
        var s = C(reconnectEnabled: true, holdOnFailure: true)
        check(s.handle(.closed(reason: -5)) == [.failStart(.core(-5))] && s.phase == .terminal, "hold: start failure still fails start")
        check(ProtectionSettings(killSwitch: false, autoReconnect: false).reconnects == false
              && ProtectionSettings(killSwitch: true, autoReconnect: false).reconnects
              && ProtectionSettings(killSwitch: false, autoReconnect: true).reconnects, "reconnects = auto || kill switch")
    }

    // TunBacklog: a refused packet holds back the rest of its batch and the next read
    do {
        let b = TunBacklog()
        var sent: [UInt8] = []
        var refuse: UInt8? = nil   // the fake core refuses this packet
        var rearms = 0
        let send = { (p: Data) -> Bool in sent.append(p[0]); return p[0] != refuse }
        let batch = (0..<4).map { Data([UInt8($0)]) }
        b.feed(batch, send: send) { rearms += 1 }
        check(sent == [0, 1, 2, 3] && rearms == 1 && !b.waiting, "backlog: all fed, then rearm")
        sent = []; refuse = 1
        b.feed(batch, send: send) { rearms += 1 }
        check(sent == [0, 1] && rearms == 1 && b.waiting, "backlog: refused mid-batch holds rest and rearm")
        refuse = 2
        b.resume(send: send)
        check(sent == [0, 1, 2] && rearms == 1 && b.waiting, "backlog: refused again on resume, still held")
        refuse = nil
        b.resume(send: send)
        check(sent == [0, 1, 2, 3] && rearms == 2 && !b.waiting, "backlog: resume feeds the rest in order, then rearm")
        sent = []; refuse = 3
        b.feed(batch, send: send) { rearms += 1 }
        check(sent == [0, 1, 2, 3] && rearms == 2 && b.waiting, "backlog: refused last packet still holds rearm")
        refuse = nil
        b.resume(send: send)
        check(sent == [0, 1, 2, 3] && rearms == 3 && !b.waiting, "backlog: resume with nothing left rearms")
    }

    // SnapshotIngestState: boot change ordering
    do {
        func smp(_ seq: UInt64) -> TunnelSample {
            TunnelSample(seq: seq, wallMs: seq * 1000, monoMs: seq * 1000, paths: [], bytesTx: 0, bytesRx: 0,
                         dgramSent: 0, dgramLost: 0, delivered: 0, gapCount: 0, gapFilled: 0,
                         gapTimeout: 0, ackDemote: 0, residenceBuckets: [])
        }
        func snap(boot: UInt64, seq: UInt64, ts: Double, samples: [UInt64]) -> TunnelSnapshot {
            TunnelSnapshot(timestamp: ts, clientState: 2, connectedSince: nil, paths: [],
                           seq: seq, samples: samples.map(smp), bootId: boot)
        }
        var st = SnapshotIngestState()
        // Self-accept: first reply (and a restart with LOW seq) ingests under the bumped epoch.
        let e0 = st.epoch
        let v1 = st.accept(replyEpoch: e0, isUp: true, snapshot: snap(boot: 1, seq: 500, ts: 10, samples: [1, 2]))
        check(v1 == .ingest(fresh: [1, 2].map(smp), resetHistories: true), "ingest: first reply self-accepts")
        // Same boot, same-epoch (adopted) reply: normal path, dedup, no reset.
        let v2 = st.accept(replyEpoch: st.epoch, isUp: true, snapshot: snap(boot: 1, seq: 501, ts: 11, samples: [2, 3]))
        check(v2 == .ingest(fresh: [smp(3)], resetHistories: false), "ingest: dedup, no reset")
        // Restart to boot B with a LOW seq: not rejected by old baseline.
        let eA = st.epoch
        let vB = st.accept(replyEpoch: eA, isUp: true, snapshot: snap(boot: 2, seq: 3, ts: 20, samples: [1]))
        check(vB == .ingest(fresh: [smp(1)], resetHistories: true), "ingest: restarted provider low seq accepted")
        check(st.cursor.request?.bootId == 2 && st.cursor.request?.sinceSeq == 1, "cursor on B")
        // Delayed reply from boot A captured under the OLD epoch: dropped; cursor stays on B.
        let late = st.accept(replyEpoch: eA, isUp: true, snapshot: snap(boot: 1, seq: 600, ts: 21, samples: [9]))
        check(late == .drop, "ingest: delayed old-boot reply dropped")
        check(st.cursor.request?.bootId == 2 && st.cursor.request?.sinceSeq == 1, "cursor stays on B after delayed A")
        // Not up => drop; session end bumps epoch so in-flight replies die.
        // Same boot, older or repeated seq: dropped (out-of-order reply).
        check(st.accept(replyEpoch: st.epoch, isUp: true, snapshot: snap(boot: 2, seq: 3, ts: 21, samples: [])) == .drop,
              "ingest: seq regression dropped")
        check(st.accept(replyEpoch: st.epoch, isUp: false, snapshot: snap(boot: 2, seq: 4, ts: 22, samples: [])) == .drop, "ingest: down drops")
        let eb = st.epoch; st.sessionEnded()
        check(st.accept(replyEpoch: eb, isUp: true, snapshot: snap(boot: 2, seq: 4, ts: 22, samples: [])) == .drop, "ingest: pre-session reply dropped")
    }

    func runServerPinCases() {
        let PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        let srv = ServerSettings(host: "203.0.113.5", port: 8443, serverName: "", authKey: "k", insecure: false, pin: PIN)
        let dict = srv.toProviderConfiguration()
        check(dict["serverPin"] as? String == PIN, "pin written")
        check(dict.values.allSatisfy { ($0 as? String) != "k" }, "key not in providerConfiguration")
        check(ServerSettings(providerConfiguration: dict, authKey: "k") == srv, "pin read back")
        var old = dict; old.removeValue(forKey: "serverPin")            // saved before the pin existed
        check(ServerSettings(providerConfiguration: old, authKey: "k")?.pin == "", "absent key = no pin")
        var wrong = dict; wrong["serverPin"] = NSNumber(value: 1)
        check(ServerSettings(providerConfiguration: wrong, authKey: "k") == nil, "wrong-typed pin is corrupt")
        for damaged in [" ", " " + PIN, PIN + "\n"] {                    // never trimmed into "no pin" or a clean pin
            var d = dict; d["serverPin"] = damaged
            check(ServerSettings(providerConfiguration: d, authKey: "k")?.pin == damaged, "pin kept as stored")
            check(ServerSettings(providerConfiguration: d, authKey: "k")?.pinUse == .use(damaged), "damaged pin goes to the setter, which rejects it")
        }
        check(srv.pinUse == .use(PIN), "pin alone is used")
        check(ServerSettings(host: "h", port: 443, serverName: "", authKey: "k", insecure: false).pinUse == .none, "no pin")
        check(ServerSettings(host: "h", port: 443, serverName: "", authKey: "k", insecure: true, pin: PIN).pinUse == .refuse, "pin + insecure refused")
        check(ServerSettings(host: "h", port: 443, serverName: "", authKey: "k", insecure: false, pin: "\u{0}" + PIN).pinUse == .refuse, "NUL-led pin refused, not read as empty")
    }
    func runDraftServerCases() {
        let PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        let srv = ServerSettings(host: "203.0.113.5", port: 8443, serverName: "", authKey: "k", insecure: false, pin: PIN)
        var d = AppDraft(); d.setServer(srv)
        check(d.serverPin == PIN && d.authKey == "k" && d.insecure == false && d.tlsServerName == "", "setServer copies the server part")
        check(d.serverSettings() == srv, "draft -> server keeps the pin")
        var back = AppDraft()        // draft -> ServerSettings -> providerConfiguration -> ServerSettings -> draft
        back.setServer(ServerSettings(providerConfiguration: d.serverSettings()!.toProviderConfiguration(), authKey: d.authKey)!)
        check(back.serverPin == PIN, "pin survives the stored form")
        var e = AppDraft(); e.addressText = "not a host!!"
        check(e.serverSettings() == nil, "unparsable address")
    }
    runServerPinCases()
    runDraftServerCases()

    return failures
}

// MARK: - SettingsCore (async, @MainActor)

private final class FakeDraftStore: DraftStore {
    var persisted: [AppDraft] = []
    var failNext = false
    var failAll = false
    var onPersist: ((AppDraft) async -> Void)?
    struct Boom: Error {}
    func persist(_ draft: AppDraft) async throws {
        await onPersist?(draft)
        await Task.yield()
        if failAll { throw Boom() }
        if failNext { failNext = false; throw Boom() }
        persisted.append(draft)
    }
}

/// Returns the failure count. Separate from runPureCases() because the
/// SettingsCore contract is async; both runners call both.
@MainActor
func runSettingsCoreCases() async -> Int {
    var failures = 0
    func check(_ cond: Bool, _ msg: String) { if !cond { failures += 1; print("FAIL: \(msg)") } }

    func good() -> AppDraft {
        var d = AppDraft()
        d.addressText = "example.net:443"
        return d
    }
    func make(_ d0: AppDraft? = nil, persisted: Bool = true) -> (SettingsCore, FakeDraftStore) {
        let d = d0 ?? good()
        let st = FakeDraftStore()
        let c = SettingsCore(store: st)
        c.load(initial: d, persisted: persisted)
        return (c, st)
    }

    // fieldErrors matrix
    var d = AppDraft()
    check(d.fieldErrors()[.address] == "Enter a server address" && !d.isValid, "err blank address")
    d.addressText = "host:99999"
    check(d.fieldErrors()[.address] == "Port must be 1-65535", "err bad port")
    d.addressText = "[fd00::1]:0"
    check(d.fieldErrors()[.address] == "Port must be 1-65535", "err bad v6 port")
    d.addressText = "a b"
    check(d.fieldErrors()[.address] == "Enter a server address", "err whitespace address")
    d.addressText = "host"
    check(d.isValid, "bare host valid")
    d.reorder.enabled = true
    check(d.fieldErrors()[.reorderPorts] == "Enter at least one valid port", "err reorder no ports")
    d.reorder.portsText = "bad, 99999"
    check(d.fieldErrors()[.reorderPorts] != nil, "err reorder no valid ports")
    d.reorder.portsText = "bad, 443"
    check(d.isValid && d.reorderPorts == [443], "reorder skips bad tokens")
    let scan = ReorderSettings.scanPorts(" 443, x ,443, 0, 70000, ,5401")
    check(scan.valid == [443, 5401] && scan.invalid == ["x", "0", "70000"], "scanPorts valid/invalid")
    d.reorder.portsText = (1...20).map(String.init).joined(separator: ",")
    check(d.reorderPorts == Array(1...16), "reorder ports capped at maxRules")
    d.reorder.portsText = "bad, 443"
    d.split.redundantEnabled = true
    d.redundantPortsText = "443,bad"
    check(d.fieldErrors()[.redundantPorts] == "Enter ports as a comma-separated list (1-65535)", "err redundant raw")
    d.redundantPortsText = ""
    check(d.isValid, "redundant blank = all UDP valid")
    d.split.redundantEnabled = false
    d.redundantPortsText = "443,bad"
    check(d.isValid, "redundant text ignored when off")
    d.paths = PathPolicy(wifi: false, cellular: false)
    check(d.fieldErrors()[.paths] == "Turn on at least one connection type", "err paths")

    // derivedSplit: valid edit never carries a stale malformed flag
    var m = good()
    m.split = SplitSettings(scheduler: .wlb, redundantEnabled: true, redundantPorts: [], redundantPortsMalformed: true)
    check(m.derivedSplit.redundantPortsMalformed, "untouched malformed stays fail-closed")
    m.redundantPortsText = "443, 8443"
    check(!m.derivedSplit.redundantPortsMalformed && m.derivedSplit.redundantPorts == [443, 8443], "valid text clears malformed")
    check(m.derivedSplit.scheduler == .wlb, "derivedSplit keeps scheduler")

    // lastPersisted init => flush true immediately, nothing persisted
    do {
        let (c, st) = make()
        check(await c.flush() && st.persisted.isEmpty, "flush true immediately when persisted")
        let (c2, _) = make(good(), persisted: false)
        check(c2.lastPersisted == nil, "absent: lastPersisted nil")
    }
    // locked via editable
    do {
        let (c, st) = make()
        c.editable = { false }
        c.update { $0.insecure = true }
        check(!c.draft.insecure && st.persisted.isEmpty, "locked: update ignored")
        _ = await c.flush()
        check(st.persisted.isEmpty, "locked: nothing saved")
    }
    // valid edit autosaves
    do {
        let (c, st) = make()
        c.update { $0.insecure = true }
        check(await c.flush(), "autosave flush true")
        check(st.persisted.last?.insecure == true && c.lastPersisted == c.draft, "autosave persisted")
    }
    // invalid blocks saves, incl raw 443,bad
    do {
        let (c, st) = make()
        c.update { $0.split = $0.split.tapped(.redundant); $0.redundantPortsText = "443,bad" }
        check(c.fieldErrors[.redundantPorts] != nil, "invalid: error shown")
        check(!(await c.flush()) && st.persisted.isEmpty, "invalid: flush false, nothing saved")
        c.update { $0.redundantPortsText = "443" }
        check(await c.flush() && st.persisted.last?.derivedSplit.redundantPorts == [443], "fixed text saves")
    }
    // latest wins, no lost update (edit lands mid-persist)
    do {
        let (c, st) = make()
        var first = true
        st.onPersist = { _ in
            if first { first = false; await MainActor.run { c.update { $0.tlsServerName = "b" } } }
        }
        c.update { $0.insecure = true }
        check(await c.flush(), "latest-wins flush true")
        check(st.persisted.count == 2 && st.persisted.last?.tlsServerName == "b" && st.persisted.last?.insecure == true,
              "latest-wins: both edits land, last persisted is newest")
        check(c.lastPersisted == c.draft, "latest-wins lastPersisted == draft")
    }
    // conflation: sync burst => one persist
    do {
        let (c, st) = make()
        c.update { $0.tlsServerName = "a" }
        c.update { $0.tlsServerName = "ab" }
        c.update { $0.tlsServerName = "abc" }
        check(await c.flush() && st.persisted.count == 1 && st.persisted[0].tlsServerName == "abc", "burst conflates to one persist")
    }
    // saveError surfaces, flush false, recovers
    do {
        let (c, st) = make()
        st.failNext = true
        c.update { $0.insecure = true }
        check(!(await c.flush()), "failure: flush false")
        check(c.saveError != nil && c.lastPersisted != c.draft, "failure: saveError set")
        c.update { $0.tlsServerName = "x" }
        check(await c.flush() && c.saveError == nil, "failure: next edit recovers")
    }
    // legacy combo (scheduler nil) preserved on unrelated edit
    do {
        var l = good()
        l.split = SplitSettings(scheduler: nil, redundantEnabled: false, redundantPorts: [], redundantPortsMalformed: false)
        let (c, st) = make(l)
        c.update { $0.insecure = true }
        _ = await c.flush()
        check(st.persisted.last?.derivedSplit.scheduler == nil, "legacy scheduler nil preserved")
    }
    // valid ports edit over a malformed list persists malformed=false
    do {
        var l = good()
        l.split = SplitSettings(scheduler: .minrtt, redundantEnabled: true, redundantPorts: [], redundantPortsMalformed: true)
        let (c, st) = make(l)
        c.update { $0.insecure = true }
        _ = await c.flush()
        check(st.persisted.last?.derivedSplit.redundantPortsMalformed == true, "unrelated edit keeps malformed")
        c.update { $0.redundantPortsText = "4433" }
        _ = await c.flush()
        check(st.persisted.last?.derivedSplit.redundantPortsMalformed == false
              && st.persisted.last?.derivedSplit.redundantPorts == [4433], "valid ports edit clears malformed")
    }
    // autosave=false queues nothing until commitFirst
    do {
        let (c, st) = make(AppDraft(), persisted: false)
        c.autosave = false
        c.update { $0.addressText = "example.net" }
        check(!(await c.flush()) && st.persisted.isEmpty, "setup: flush persists nothing")
        check(await c.commitFirst() && st.persisted.count == 1 && c.autosave && c.lastPersisted == c.draft, "commitFirst persists + enables autosave")
        c.update { $0.insecure = true }
        check(await c.flush() && st.persisted.count == 2, "autosave on after commitFirst")
    }
    // edit during in-flight commitFirst => returns only after the newer draft persisted
    do {
        let (c, st) = make(AppDraft(), persisted: false)
        c.autosave = false
        c.update { $0.addressText = "example.net" }
        var edited = false
        st.onPersist = { _ in
            if !edited { edited = true; c.update { $0.insecure = true } }
        }
        let ok = await c.commitFirst()
        check(ok && st.persisted.count == 2 && st.persisted.last?.insecure == true
              && c.lastPersisted == c.draft, "commitFirst drains mid-persist edit")
    }
    // commitFirst refuses an invalid draft; surfaces failure
    do {
        let (c, st) = make(AppDraft(), persisted: false)
        c.autosave = false
        check(!(await c.commitFirst()) && st.persisted.isEmpty && !c.autosave, "commitFirst invalid refused")
        c.update { $0.addressText = "example.net" }
        st.failNext = true
        check(!(await c.commitFirst()) && c.saveError != nil && !c.autosave, "commitFirst failure")
    }
    // skip: autosave true in absent => first valid edit persists
    do {
        let (c, st) = make(AppDraft(), persisted: false)
        c.update { $0.addressText = "example.net" }
        check(await c.flush() && st.persisted.count == 1, "post-skip valid edit autosaves")
    }
    failures += await runLinkPromptCases()
    return failures
}

// MARK: - SettingsCore link prompt

@MainActor
private func runLinkPromptCases() async -> Int {
    var failures = 0
    func check(_ cond: Bool, _ msg: String) { if !cond { failures += 1; print("FAIL: \(msg)") } }
    let PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    let link = ConnectLink(host: "203.0.113.5", port: 8443, authKey: "newkey", pin: PIN)
    let OK = LinkParse.ok(link)
    let confirmUnbusy = LinkPrompt.confirm(server: "203.0.113.5:8443", pinned: true, busy: false, error: nil)
    func base() -> AppDraft { var d = AppDraft(); d.addressText = "example.net:443"; d.authKey = "oldkey"; return d }
    func make(_ parsed: LinkParse = OK, persisted: Bool = true) -> (SettingsCore, FakeDraftStore) {
        let st = FakeDraftStore()
        let c = SettingsCore(store: st)
        c.load(initial: base(), persisted: persisted)
        c.parseLink = { _ in parsed }
        return (c, st)
    }

    // 1: pinned link prompts, confirm applies and saves once
    do {
        let (c, st) = make()
        var calls = 0; c.onChange = { calls += 1 }
        c.offerLink("mqvpn://x")
        check(c.linkPrompt == confirmUnbusy && c.draft == base() && c.inputEpoch == 0 && calls > 0, "1: offer prompts, draft untouched")
        await c.confirmLink()
        check(c.draft == base().withLink(link) && st.persisted == [c.draft], "1: applied and saved once")
        check(c.linkPrompt == nil && c.inputEpoch == 1 && c.lastPersisted == c.draft, "1: prompt cleared, epoch 0 -> 1")
    }
    // 2: no pin -> pinned false, clears stored pin
    do {
        var d = base(); d.serverPin = PIN
        let st = FakeDraftStore(); let c = SettingsCore(store: st); c.load(initial: d, persisted: true)
        c.parseLink = { _ in .ok(ConnectLink(host: "203.0.113.5", port: 8443, authKey: "k2", pin: "")) }
        c.offerLink("l")
        check(c.linkPrompt == .confirm(server: "203.0.113.5:8443", pinned: false, busy: false, error: nil), "2: pinned false")
        await c.confirmLink()
        check(c.draft.serverPin == "" && c.draft.authKey == "k2", "2: stored pin cleared")
        check(st.persisted.last?.serverPin == "" && st.persisted.count == 1, "2: saved draft has no pin")
    }
    // 3, 4: rejections touch nothing and echo nothing
    do {
        let (c, st) = make(.invalid)
        c.offerLink("mqvpn://secret-text-123")
        check(c.linkPrompt == .rejected("This is not a valid mqvpn link"), "3: invalid message")
        if case .rejected(let m)? = c.linkPrompt { check(!m.contains("secret-text-123"), "3: no offered text") }
        check(c.draft == base() && st.persisted.isEmpty && c.inputEpoch == 0, "3: untouched")
        let (c2, _) = make(.unusableKey)
        c2.offerLink("l")
        check(c2.linkPrompt == .rejected("This link's access key can't be used in the app"), "4: unusable key message")
    }
    // 5: trimmed before parsing
    do {
        let (c, _) = make()
        var seen: String?
        c.parseLink = { seen = $0; return OK }
        c.offerLink("  \n mqvpn://x \t\n")
        check(seen == "mqvpn://x", "5: trimmed")
    }
    // 6: dismiss changes nothing
    do {
        let (c, st) = make()
        c.offerLink("l"); c.dismissLink()
        check(c.linkPrompt == nil && c.draft == base() && st.persisted.isEmpty && c.inputEpoch == 0, "6: dismiss")
        await c.confirmLink()
        check(c.draft == base() && st.persisted.isEmpty, "6: nothing pending after dismiss")
    }
    // 7: second offer while confirm shows is ignored
    do {
        let (c, _) = make()
        c.offerLink("a")
        c.parseLink = { _ in .ok(ConnectLink(host: "198.51.100.1", port: 1, authKey: "other", pin: "")) }
        c.offerLink("b")
        check(c.linkPrompt == confirmUnbusy, "7: prompt unchanged")
        await c.confirmLink()
        check(c.draft.authKey == "newkey" && c.draft.serverPin == PIN, "7: first link applied")
    }
    // 8: offer while a rejection shows is ignored
    do {
        let (c, _) = make(.invalid)
        c.offerLink("a"); c.parseLink = { _ in OK }; c.offerLink("b")
        check(c.linkPrompt == .rejected("This is not a valid mqvpn link"), "8: rejection kept")
    }
    // 9: locked -> Disconnect first; pre-connect flush still saves
    do {
        let (c, st) = make()
        c.offerLink("l")
        c.editable = { false }
        await c.confirmLink()
        check(c.linkPrompt == .confirm(server: "203.0.113.5:8443", pinned: true, busy: false, error: "Disconnect first"), "9: disconnect first")
        check(c.draft == base() && st.persisted.isEmpty && c.inputEpoch == 0, "9: untouched")
        let (c2, st2) = make()
        c2.update { $0.insecure = true }
        c2.editable = { false }
        check(await c2.flush() && st2.persisted.last?.insecure == true, "9: flush saves while locked")
    }
    // 10: another invalid field
    do {
        var d = base(); d.reorder.enabled = true
        let st = FakeDraftStore(); let c = SettingsCore(store: st); c.load(initial: d, persisted: true)
        c.parseLink = { _ in OK }
        c.offerLink("l"); await c.confirmLink()
        check(c.linkPrompt == .confirm(server: "203.0.113.5:8443", pinned: true, busy: false,
                                       error: "Fix this in Settings first: " + AppDraft.errReorderPorts), "10: names the field")
        check(c.draft == d && st.persisted.isEmpty && c.inputEpoch == 0, "10: untouched")
    }
    // 11: first-run setup, autosave off
    do {
        let (c, st) = make(OK, persisted: false)
        c.autosave = false
        c.offerLink("l"); await c.confirmLink()
        check(c.draft.serverPin == PIN && st.persisted.isEmpty && c.linkPrompt == nil && c.inputEpoch == 1, "11: applied, not saved")
        check(await c.commitFirst() && st.persisted.last?.serverPin == PIN, "11: commitFirst saves the pin")
    }
    // 12: failing store
    do {
        let (c, st) = make()
        var seen: [String] = []
        c.onChange = {
            if let e = c.saveError { seen.append(e) }
            if case .confirm(_, _, _, let e)? = c.linkPrompt, let e { seen.append(e) }
        }
        c.offerLink("l")
        st.failNext = true
        await c.confirmLink()
        let msg = "Couldn't save the server. Try again."
        check(c.draft == base() && c.saveError == nil && c.inputEpoch == 2, "12: rolled back, epoch twice")
        check(c.linkPrompt == .confirm(server: "203.0.113.5:8443", pinned: true, busy: false, error: msg), "12: retry prompt")
        check(seen.allSatisfy { $0 == msg || $0 == "Disconnect first" } && !seen.contains { $0.contains("Save failed") || $0.contains("Boom") }, "12: no store error published")
        check(c.lastPersisted == base() && st.persisted.isEmpty && c.fieldErrors.isEmpty, "12: lastPersisted untouched, no save queued")
        await c.confirmLink()
        check(c.draft == base().withLink(link) && c.linkPrompt == nil && c.inputEpoch == 3, "12: retry applies")
        check(st.persisted == [c.draft], "12: link saved exactly once")
        let (c2, st2) = make()
        c2.offerLink("l"); st2.failNext = true; await c2.confirmLink(); c2.dismissLink()
        check(c2.draft == base() && c2.linkPrompt == nil, "12: dismiss after failure keeps pre-apply draft")
    }
    // 12b: an earlier unsaved edit keeps its save error across a failed link save
    do {
        let (c, st) = make()
        c.update { $0.insecure = true }
        st.failNext = true
        _ = await c.flush()
        let prior = c.saveError
        check(prior != nil && c.draft != c.lastPersisted, "12b: earlier save error set")
        let pre = c.draft
        c.offerLink("l"); st.failNext = true
        await c.confirmLink()
        check(c.draft == pre && c.saveError == prior, "12b: pre-import draft and saveError restored")
        let (c2, st2) = make()
        c2.offerLink("l"); st2.failNext = true; await c2.confirmLink()
        check(c2.saveError == nil, "12b: clean draft -> no save error")
    }
    // 12c: an edit whose save was still running when a link save failed does not lose its save error
    do {
        let (c, st) = make()
        var gate: CheckedContinuation<Void, Never>?
        st.onPersist = { _ in await withCheckedContinuation { gate = $0 } }
        c.update { $0.authKey = "typed" }
        while gate == nil { await Task.yield() }
        c.offerLink("l")
        let confirm = Task { await c.confirmLink() }
        await Task.yield()
        st.onPersist = nil; st.failAll = true   // the typed edit's save and the link's both fail
        gate?.resume()
        await confirm.value
        for _ in 0..<1000 where c.saveError == nil { await Task.yield() }
        check(c.draft.authKey == "typed" && c.lastPersisted?.authKey == "oldkey" && c.saveError != nil,
              "12c: the earlier edit shows its save error after a failed link save")
        st.failAll = false
        check(await c.flush() && c.lastPersisted?.authKey == "typed", "12c: and is saved once the store works")
    }
    // 12d: a key that differs from the stored one only by Unicode normalization is still saved
    do {
        let nfc = ConnectLink(host: link.host, port: link.port, authKey: "caf\u{E9}", pin: link.pin)
        let nfd = ConnectLink(host: link.host, port: link.port, authKey: "cafe\u{301}", pin: link.pin)
        let (c, st) = make(.ok(nfc))
        c.offerLink("l"); await c.confirmLink()
        let n = st.persisted.count
        c.parseLink = { _ in .ok(nfd) }
        c.offerLink("l"); await c.confirmLink()
        check(st.persisted.count == n + 1 && c.linkPrompt == nil
              && st.persisted.last.map { Array($0.authKey.utf8) } == Array("cafe\u{301}".utf8),
              "12d: normalization-only key change is persisted")
    }
    // 12e: a reload during the link save is not reported as an applied link
    do {
        let (c, st) = make()
        st.onPersist = { _ in c.load(initial: base(), persisted: true) }
        c.offerLink("l"); await c.confirmLink()
        check(c.linkPrompt == .confirm(server: ServerAddressField.format(host: link.host, port: link.port), pinned: !link.pin.isEmpty,
                                       busy: false, error: "Couldn't save the server. Try again."),
              "12e: reload mid-save leaves the prompt with an error")
    }
    // 10b: unlisted-field safety net is covered by errors.isEmpty; see confirmLink
    // 13: offer before load
    do {
        let st = FakeDraftStore(); let c = SettingsCore(store: st)
        c.parseLink = { _ in OK }
        c.offerLink("l")
        check(c.linkPrompt == confirmUnbusy, "13: offer kept before load")
        await c.confirmLink()
        check(c.linkPrompt == confirmUnbusy && st.persisted.isEmpty && c.inputEpoch == 0 && c.draft == AppDraft(), "13: confirm no-op before load")
        c.load(initial: base(), persisted: true)
        await c.confirmLink()
        check(c.draft == base().withLink(link) && c.linkPrompt == nil, "13: applies after load")
    }
    // 14: pin survives ordinary updates
    do {
        let (c, _) = make()
        c.offerLink("l"); await c.confirmLink()
        c.update { $0.addressText = "other.net:9" }
        c.update { $0.authKey = "k9" }
        let paths0 = c.draft.paths
        c.update { $0.paths = PathPolicy(wifi: true, cellular: false) }
        check(c.draft.paths != paths0 && c.draft.serverPin == PIN, "14: pin survives")
        let beforeClear = c.draft
        c.update { $0.serverPin = "" }
        var expect = beforeClear; expect.serverPin = ""
        check(c.draft == expect && c.draft.serverPin == "", "14: only the pin cleared")
    }
    // 15: update(inputAt:)
    do {
        let (c, st) = make()
        c.update(inputAt: 0) { $0.addressText = "a.net:1" }
        check(c.draft.addressText == "a.net:1", "15: current epoch edits")
        c.offerLink("l"); await c.confirmLink()
        let applied = c.draft; let n = st.persisted.count
        c.update(inputAt: 0) { $0.addressText = "stale.net:1" }
        check(c.draft == applied && st.persisted.count == n, "15: stale after apply ignored")
        c.update(inputAt: 1) { $0.addressText = "fresh.net:1" }
        check(c.draft.addressText == "fresh.net:1", "15: fresh epoch after apply applied")
        let (r, rs) = make()
        r.offerLink("l"); rs.failNext = true; await r.confirmLink()
        check(r.inputEpoch == 2, "15: epoch 2 after rollback")
        r.update(inputAt: 1) { $0.addressText = "stale.net:1" }
        check(r.draft == base() && rs.persisted.isEmpty, "15: between-epoch ignored")
        r.update(inputAt: 2) { $0.addressText = "fresh.net:1" }
        check(r.draft.addressText == "fresh.net:1", "15: fresh epoch applied")
        r.editable = { false }
        r.update(inputAt: 2) { $0.addressText = "locked.net:1" }
        check(r.draft.addressText == "fresh.net:1", "15: editable still honoured")
    }
    // 16: withLink replaces only the server part
    do {
        var d = base()
        d.insecure = true; d.tlsServerName = "sni.example"
        d.reorder.enabled = true; d.reorder.portsText = "443"
        d.paths = PathPolicy(wifi: true, cellular: false)
        let n = d.withLink(link)
        var expect = d
        expect.addressText = "203.0.113.5:8443"; expect.authKey = "newkey"; expect.serverPin = PIN
        expect.insecure = false; expect.tlsServerName = ""
        check(n == expect, "16: only server fields differ")
    }
    return failures
}
