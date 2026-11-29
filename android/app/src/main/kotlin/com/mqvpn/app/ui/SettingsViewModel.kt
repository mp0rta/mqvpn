// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app.ui

import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.mqvpn.app.data.ConnectGate
import com.mqvpn.app.data.DemoSettings
import com.mqvpn.app.data.LinkParser
import com.mqvpn.app.data.ServerAddressField
import com.mqvpn.app.data.SettingsRepository
import com.mqvpn.app.data.withLink
import com.mqvpn.sdk.core.model.LinkParse
import com.mqvpn.sdk.core.model.MqvpnLink
import com.mqvpn.sdk.core.MqvpnManager
import com.mqvpn.sdk.core.model.MqvpnState
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import javax.inject.Inject

/** Backs the settings screen; activity-scoped (MainActivity gets it with `by viewModels()`). */
@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val repository: SettingsRepository,
    private val manager: MqvpnManager,
    private val savedState: SavedStateHandle,
    private val linkParser: LinkParser,
    private val gate: ConnectGate,
) : ViewModel() {

    private val _loadError = MutableStateFlow<String?>(null)
    val loadError: StateFlow<String?> = _loadError.asStateFlow()

    /** False while a session is live (Connecting/Connected/Reconnecting) or a connect is under way: the settings are locked. */
    val isEditable: StateFlow<Boolean> = combine(manager.vpnState, gate.requested) { s, r -> s.isEditableState() && !r }
        .stateIn(
            viewModelScope, SharingStarted.Eagerly,
            manager.vpnState.value.isEditableState() && !gate.requested.value,
        )

    // The guard for edits: reads the sources, since a stateIn cache can lag them by a dispatch.
    private fun canEdit() = manager.vpnState.value.isEditableState() && !gate.requested.value

    private val _saveError = MutableStateFlow<String?>(null)
    /** A failed DataStore write; the draft keeps the edit. */
    val saveError: StateFlow<String?> = _saveError.asStateFlow()

    private val _draft = MutableStateFlow<DemoSettings?>(null)
    /** Source of truth once set: first repository emission, then local edits (later echoes ignored). */
    val draft: StateFlow<DemoSettings?> = _draft.asStateFlow()

    private val _fieldErrors = MutableStateFlow<Map<String, String>>(emptyMap())
    val fieldErrors: StateFlow<Map<String, String>> = _fieldErrors.asStateFlow()

    // G6: the only path to repository.save. Conflated, so the latest draft wins.
    private val queue = Channel<Pair<Long, DemoSettings>>(Channel.CONFLATED)
    private var requestedGen = 0L
    private val landedGen = MutableStateFlow(0L)
    private var lastPersisted: DemoSettings? = null

    /**
     * The address box's raw text once edited; null = mirror the draft. Setup and
     * Settings share it, so an unparsable entry stays visible across screens while
     * the draft keeps the last valid server (which must never be connected to then).
     * Saved state, so an entry in progress survives process recreation too.
     * Declared before init: a cached DataStore delivers the first settings inside
     * the constructor (Main.immediate), and that replay reads this.
     */
    val addressText: StateFlow<String?> = savedState.getStateFlow(ADDRESS_TEXT_KEY, null)

    private var loadJob: Job? = null

    init {
        load()
        viewModelScope.launch {
            for ((gen, d) in queue) {
                // Same value already on disk (e.g. a duplicate update): nothing to do.
                if (d != lastPersisted) persist(d)
                landedGen.value = gen
            }
        }
    }

    /** Reads the stored settings again after a failed load; no-op once loaded or while a read runs. */
    fun retryLoad() {
        if (_draft.value == null && loadJob?.isActive != true) load()
    }

    private fun load() {
        loadJob = viewModelScope.launch {
            try {
                repository.settings.collect { loaded ->
                    if (_draft.value == null) {
                        _draft.value = withRestoredAddress(loaded)
                        // Cleared only on success: the error screen stays up while a retry is pending.
                        _loadError.value = null
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (t: Throwable) {
                _loadError.value = "Load failed: ${t.message}"
            }
        }
    }

    /**
     * Replays a restored in-progress address edit onto the freshly loaded settings:
     * the box text survives process recreation (saved state) but a queued save may
     * not have landed, and the box must never show one server while connect uses
     * another. An unparsable restored text changes nothing (the draft keeps the
     * stored server and [addressTextInvalid] blocks connect).
     */
    private fun withRestoredAddress(loaded: DemoSettings): DemoSettings {
        val p = addressText.value?.let(ServerAddressField::parse) ?: return loaded
        if (p.address == loaded.serverAddress && p.port == loaded.serverPort) return loaded
        val d = loaded.copy(serverAddress = p.address, serverPort = p.port)
        _fieldErrors.value = d.fieldErrors()
        if (d.isValid()) queue.trySend(++requestedGen to d)
        return d
    }

    private suspend fun persist(d: DemoSettings) {
        _saveError.value = null
        try {
            repository.save(d)
            lastPersisted = d
        } catch (e: CancellationException) {
            throw e
        } catch (t: Throwable) {
            lastPersisted = null
            _saveError.value = "Save failed: ${t.message}"
        }
    }

    /** The address box holds text that doesn't parse; Home blocks connect on it. */
    val addressTextInvalid: StateFlow<Boolean> = addressText
        .map { it != null && ServerAddressField.parse(it) == null }
        .stateIn(
            viewModelScope, SharingStarted.Eagerly,
            addressText.value.let { it != null && ServerAddressField.parse(it) == null },
        )

    /** The one entry point for address-box edits (the address and port are one text field). */
    fun editAddress(text: String) {
        if (!canEdit()) return
        savedState[ADDRESS_TEXT_KEY] = text
        ServerAddressField.parse(text)?.let { p ->
            update { it.copy(serverAddress = p.address, serverPort = p.port) }
        }
    }

    /**
     * Applies [transform] to the draft at once; persists the whole draft only while
     * every field is valid (any invalid field blocks all persists, its error is in [fieldErrors]).
     * Ignored while a session is live or a connect is under way ([isEditable] false).
     * Returns whether the edit was accepted (false: locked, or no draft yet).
     */
    fun update(transform: (DemoSettings) -> DemoSettings): Boolean {
        if (!canEdit()) return false
        val next = transform(_draft.value ?: return false)
        _draft.value = next
        _fieldErrors.value = next.fieldErrors()
        if (next.isValid()) queue.trySend(++requestedGen to next)
        return true
    }

    private val _linkPrompt = MutableStateFlow<LinkPrompt?>(null)
    val linkPrompt: StateFlow<LinkPrompt?> = _linkPrompt.asStateFlow()

    // Plain field on purpose: it holds the access key, so it never goes to saved state.
    private var pendingLink: MqvpnLink? = null

    private val _keyShown = MutableStateFlow(false)
    /** Whether the access key is shown in clear text; not saved state. */
    val keyShown: StateFlow<Boolean> = _keyShown.asStateFlow()

    fun toggleKeyShown() {
        _keyShown.value = !_keyShown.value
    }

    /** Deep link or pasted text. Trims surrounding whitespace; ignored while a prompt is showing. */
    fun offerLink(text: String) {
        if (_linkPrompt.value != null) return
        val unusable = LinkPrompt.Rejected("This link's access key can't be used in the app")
        when (val r = linkParser.parse(text.trim())) {
            LinkParse.Invalid -> _linkPrompt.value = LinkPrompt.Rejected("This is not a valid mqvpn link")
            LinkParse.UnusableKey -> _linkPrompt.value = unusable
            is LinkParse.Ok -> {
                if (r.link.authKey != r.link.authKey.trim()) {
                    _linkPrompt.value = unusable
                } else {
                    pendingLink = r.link
                    _linkPrompt.value = LinkPrompt.Confirm(
                        ServerAddressField.format(r.link.host, r.link.port), r.link.pin.isNotEmpty(),
                    )
                }
            }
        }
    }

    fun confirmLink() {
        val link = pendingLink ?: return
        val shown = _linkPrompt.value as? LinkPrompt.Confirm ?: return
        val draft = _draft.value ?: return
        if (shown.busy) return
        if (!canEdit()) {
            _linkPrompt.value = shown.copy(error = "Disconnect first")
            return
        }
        val next = draft.withLink(link)
        if (!next.isValid()) {
            _linkPrompt.value = shown.copy(error = "Fix this in Settings first: " + next.fieldErrors().values.first())
            return
        }
        val before = draft
        val beforeAddressText = addressText.value
        val beforeUnsaved = requestedGen != landedGen.value
        if (!update { next }) {
            _linkPrompt.value = shown.copy(error = "Disconnect first")
            return
        }
        _keyShown.value = false
        savedState[ADDRESS_TEXT_KEY] = null
        _linkPrompt.value = shown.copy(busy = true, error = null)
        viewModelScope.launch {
            flush()
            if (_saveError.value == null) {
                pendingLink = null
                _linkPrompt.value = null
            } else {
                // Put the pre-apply state back: a failed save changes nothing.
                _draft.value = before
                _fieldErrors.value = before.fieldErrors()
                savedState[ADDRESS_TEXT_KEY] = beforeAddressText
                // An earlier edit still waiting to be saved was replaced in the queue by this attempt: save it again.
                if (beforeUnsaved && before.isValid()) queue.trySend(++requestedGen to before)
                // Fixed text: saveError interpolates an exception message.
                _linkPrompt.value = shown.copy(busy = false, error = "Couldn't save the server. Try again.")
            }
        }
    }

    fun dismissLink() {
        if ((_linkPrompt.value as? LinkPrompt.Confirm)?.busy == true) return
        pendingLink = null
        _linkPrompt.value = null
    }

    /**
     * Returns once the latest queued save has landed (success or failure). With an
     * invalid draft nothing was queued, so it returns after any earlier save drains
     * and persists nothing; it never hangs.
     */
    suspend fun flush() {
        val target = requestedGen
        landedGen.first { it >= target }
    }

    companion object {
        private const val ADDRESS_TEXT_KEY = "address_text"
    }
}

private fun DemoSettings.fieldErrors(): Map<String, String> = buildMap {
    if (!hostValid()) put("serverAddress", "Enter a server address")
    if (!portValid()) put("serverPort", "Port must be 1-65535")
    if (!reorderPortsValid()) put("reorderPorts", "Enter at least one valid port")
    if (redundantEnabled && !redundantPortsValid()) put("redundantPorts", "Enter ports as a comma-separated list (1-65535)")
    if (!pathPolicyValid()) put("paths", "Turn on at least one connection type")
}

private fun MqvpnState.isEditableState(): Boolean = when (this) {
    MqvpnState.Disconnected, is MqvpnState.Error -> true
    MqvpnState.Connecting, is MqvpnState.Reconnecting, is MqvpnState.Connected -> false
}

sealed interface LinkPrompt {
    /** [server] is "host:port" via ServerAddressField.format. [error] is set when apply was refused or the save failed. */
    data class Confirm(val server: String, val pinned: Boolean, val busy: Boolean = false, val error: String? = null) : LinkPrompt
    data class Rejected(val message: String) : LinkPrompt
}
