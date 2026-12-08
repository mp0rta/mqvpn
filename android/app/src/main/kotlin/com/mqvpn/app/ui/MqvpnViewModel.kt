// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.ui

import android.content.Intent
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.mqvpn.app.data.ConnectGate
import com.mqvpn.app.data.DemoSettings
import com.mqvpn.app.service.MyVpnService
import com.mqvpn.sdk.core.MqvpnManager
import com.mqvpn.sdk.core.model.MqvpnConfig
import com.mqvpn.sdk.core.model.MqvpnState
import com.mqvpn.sdk.core.model.PathInfo
import com.mqvpn.sdk.core.model.ReorderStats
import com.mqvpn.sdk.core.model.VpnStats
import com.mqvpn.sdk.network.PathType
import com.mqvpn.sdk.network.TransportAvailability
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

@HiltViewModel
class MqvpnViewModel(
    private val manager: MqvpnManager,
    transportAvailability: TransportAvailability,
    private val gate: ConnectGate,
    private val clock: () -> Long,
    private val nanoClock: () -> Long,
) : ViewModel() {

    // Primary constructor takes clock/nanoClock as immutable vals so they
    // are set before init{} launches the collectors below — a `var`
    // mutated by a secondary constructor's body runs AFTER init{} on the
    // primary constructor, which happened to work only because
    // StandardTestDispatcher queues launched coroutines instead of running
    // them inline; an UnconfinedTestDispatcher would start the collectors
    // synchronously and silently observe the wall clock instead. Hilt only
    // sees this @Inject-annotated secondary constructor, so DI is
    // unaffected; tests use the primary constructor directly with fixed
    // clocks. See G6: injectable-clock is a pre-approved exception, not a
    // test-only production flag.
    @Inject constructor(
        manager: MqvpnManager,
        transportAvailability: TransportAvailability,
        gate: ConnectGate,
    ) : this(manager, transportAvailability, gate, System::currentTimeMillis, System::nanoTime)

    /** Transports with a connected network now; valid with or without a tunnel. */
    val availableTransports: StateFlow<Set<PathType>> = transportAvailability.available

    private val eventLog = EventLog()

    private val _events = MutableStateFlow<List<LogEvent>>(emptyList())
    val events: StateFlow<List<LogEvent>> = _events.asStateFlow()

    private val _connectPending = MutableStateFlow(false)
    val connectPending: StateFlow<Boolean> = _connectPending.asStateFlow()

    private val _connectError = MutableStateFlow<String?>(null)
    val connectError: StateFlow<String?> = _connectError.asStateFlow()

    private val _banner = MutableStateFlow<BannerView?>(null)
    val banner: StateFlow<BannerView?> = _banner.asStateFlow()
    private var bannerJob: Job? = null
    private var wasActive: Set<PathType> = emptySet()
    private var latestState: MqvpnState = MqvpnState.Disconnected

    private val bandwidth = BandwidthHistory()
    private var latestPaths: List<PathInfo> = emptyList()
    private var tickerJob: Job? = null

    // Ticker inputs come from eagerly collected manager flows (see init); the
    // stateIn(WhileSubscribed) views below freeze when no tab subscribes.
    private var latestStats: VpnStats = VpnStats()
    private var latestReorderStats: ReorderStats = ReorderStats()
    private val reorder = ReorderHistory()
    private val dgramLoss = DgramLossWindow()
    private var connectedAt: Long? = null

    private val _reorderHistory = MutableStateFlow(ReorderHistoryState())
    val reorderHistory: StateFlow<ReorderHistoryState> = _reorderHistory.asStateFlow()

    private val _lossPct = MutableStateFlow<Double?>(null)
    val lossPct: StateFlow<Double?> = _lossPct.asStateFlow()

    private val _elapsedSec = MutableStateFlow<Long?>(null)
    val elapsedSec: StateFlow<Long?> = _elapsedSec.asStateFlow()

    private val _bandwidthHistory = MutableStateFlow(BandwidthHistoryState())
    val bandwidthHistory: StateFlow<BandwidthHistoryState> = _bandwidthHistory.asStateFlow()

    val vpnState: StateFlow<MqvpnState> = manager.vpnState
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), MqvpnState.Disconnected)

    val stats: StateFlow<VpnStats> = manager.stats
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), VpnStats())

    val paths: StateFlow<List<PathInfo>> = manager.paths
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), emptyList())

    val reorderStats: StateFlow<ReorderStats> = manager.reorderStats
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), ReorderStats())

    init {
        viewModelScope.launch {
            manager.vpnState.collect {
                latestState = it
                // The failover notice belongs to a live session: a drop or a reconnect has its own status line.
                if (it !is MqvpnState.Connected) {
                    setBanner(null)
                    wasActive = emptySet()
                }
                eventLog.ingestState(it, clock())
                publishEvents()
                when (it) {
                    is MqvpnState.Connected, is MqvpnState.Reconnecting -> {
                        if (it is MqvpnState.Connected) {
                            // Prefer the service's timestamp: a re-attached UI
                            // (activity recreated, task swiped away) then shows
                            // the session's real elapsed time, not time-since-replay.
                            if (connectedAt == null) {
                                connectedAt = it.tunnelInfo.connectedAtMs
                                    .takeIf { ms -> ms > 0 } ?: clock()
                            }
                        } else {
                            connectedAt = null
                            _elapsedSec.value = null
                        }
                        if (tickerJob?.isActive != true) {
                            tickerJob = viewModelScope.launch { bandwidthTickerLoop() }
                        }
                    }
                    is MqvpnState.Disconnected, is MqvpnState.Error -> {
                        tickerJob?.cancel()
                        tickerJob = null
                        bandwidth.clear()
                        _bandwidthHistory.value = BandwidthHistoryState()
                        reorder.clear()
                        dgramLoss.clear()
                        connectedAt = null
                        _reorderHistory.value = ReorderHistoryState()
                        _lossPct.value = null
                        _elapsedSec.value = null
                    }
                    is MqvpnState.Connecting -> {
                        // mid-session handshake re-emits Connecting: pause ticks, keep history
                        tickerJob?.cancel()
                        tickerJob = null
                        connectedAt = null
                        _elapsedSec.value = null
                    }
                }
            }
        }
        viewModelScope.launch { manager.stats.collect { latestStats = it } }
        viewModelScope.launch { manager.reorderStats.collect { latestReorderStats = it } }
        viewModelScope.launch {
            manager.paths.collect {
                (latestState as? MqvpnState.Connected)?.let { s ->
                    val info = s.tunnelInfo
                    // The client's own setting decides which of its paths idle, whatever the server applied.
                    val backup = (info.requestedScheduler ?: info.serverScheduler) == MqvpnConfig.Scheduler.FAILOVER
                    setBanner(failoverBanner(latestPaths, it, wasActive, backup, _banner.value))
                }
                wasActive = wasActive + activeTypes(it)
                latestPaths = it
                eventLog.ingestPaths(it, clock())
                publishEvents()
            }
        }
    }

    // Every banner write goes through here, so a pending dismiss never clears a newer banner.
    private fun setBanner(b: BannerView?) {
        if (b == _banner.value) return
        bannerJob?.cancel()
        _banner.value = b
        if (b?.tone == Tone.OK) bannerJob = viewModelScope.launch { delay(3_500); _banner.value = null }
    }

    private fun publishEvents() {
        _events.value = eventLog.events
    }

    private suspend fun bandwidthTickerLoop() {
        while (true) {
            delay(1_000)
            val now = clock()
            val samples = bandwidth.onTick(latestPaths, nanoClock(), now)
            _bandwidthHistory.value = BandwidthHistoryState(samples, bandwidth.ifaceSlots())
            _reorderHistory.value = reorder.onTick(latestReorderStats, now)
            _lossPct.value = dgramLoss.onTick(latestStats.dgramSent, latestStats.dgramLost, now)
            _elapsedSec.value = connectedAt?.let { (now - it) / 1000 }
        }
    }

    /** The Connect tap: locks the settings until [connect] hands over or [abortConnect]. */
    fun beginConnect() = gate.begin()

    /** The attempt ended before [connect] (permission refused, nothing to connect). */
    fun abortConnect() = gate.end()

    fun connect(settings: DemoSettings) {
        if (_connectPending.value) return
        _connectPending.value = true
        _connectError.value = null
        viewModelScope.launch {
            try {
                val cfg = settings.toMqvpnConfig()
                manager.connect(cfg, MyVpnService::class.java)
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                _connectError.value = "Connect failed: ${t.message}"
            } finally {
                _connectPending.value = false
                gate.end()
            }
        }
    }

    fun disconnect() {
        manager.disconnect()
    }

    fun prepareVpn(): Intent? = manager.prepareVpn()

    // Only the process-wide gate is released here, so a finished activity cannot leave it closed;
    // the service and manager are not torn down: they outlive this ViewModel.
    override fun onCleared() {
        gate.end()
    }
}
