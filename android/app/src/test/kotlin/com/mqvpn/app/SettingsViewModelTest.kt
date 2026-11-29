// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 mp0rta and mqvpn contributors

package com.mqvpn.app

import androidx.lifecycle.SavedStateHandle
import com.mqvpn.app.data.ConnectGate
import com.mqvpn.app.data.DemoSettings
import com.mqvpn.app.data.LinkParser
import com.mqvpn.app.data.SettingsRepository
import com.mqvpn.app.data.withLink
import com.mqvpn.app.ui.LinkPrompt
import com.mqvpn.app.ui.SettingsViewModel
import com.mqvpn.sdk.core.MqvpnManager
import com.mqvpn.sdk.core.model.LinkParse
import com.mqvpn.sdk.core.model.MqvpnError
import com.mqvpn.sdk.core.model.MqvpnLink
import com.mqvpn.sdk.core.model.MqvpnState
import com.mqvpn.sdk.core.model.ReconnectInfo
import com.mqvpn.sdk.core.model.TunnelInfo
import io.mockk.coEvery
import io.mockk.coVerify
import io.mockk.every
import io.mockk.mockk
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.IOException

private const val PIN = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"

@OptIn(ExperimentalCoroutinesApi::class)
class SettingsViewModelTest {

    private val testDispatcher = StandardTestDispatcher()

    private val stateFlow = MutableStateFlow<MqvpnState>(MqvpnState.Disconnected)
    private val mockManager = mockk<MqvpnManager>(relaxed = true).also {
        every { it.vpnState } returns stateFlow
    }

    private val testSettings = DemoSettings(serverAddress = "repo.example.com", serverPort = 1234)
    private val settingsFlow = MutableStateFlow(testSettings)
    private val mockRepository = mockk<SettingsRepository>(relaxed = true).also {
        every { it.settings } returns settingsFlow
        coEvery { it.save(any()) } returns Unit
    }

    private var parsed: LinkParse = LinkParse.Invalid
    private val linkParser = LinkParser { parsed }
    private val gate = ConnectGate()

    private lateinit var viewModel: SettingsViewModel

    @Before
    fun setUp() {
        Dispatchers.setMain(testDispatcher)
        viewModel = SettingsViewModel(mockRepository, mockManager, SavedStateHandle(), linkParser, gate)
    }

    @After
    fun tearDown() {
        Dispatchers.resetMain()
    }

    @Test
    fun `repository read failure surfaces loadError and leaves draft null`() = runTest(testDispatcher) {
        val failingRepository = mockk<SettingsRepository>(relaxed = true).also {
            every { it.settings } returns flow { throw IllegalStateException("boom") }
        }
        val failingViewModel = SettingsViewModel(failingRepository, mockManager, SavedStateHandle(), linkParser, gate)
        advanceUntilIdle()

        assertNull(failingViewModel.draft.value)
        assertEquals("Load failed: boom", failingViewModel.loadError.value)
    }

    @Test
    fun `retryLoad after a failed read loads the settings and clears loadError`() = runTest(testDispatcher) {
        var reads = 0
        val flakyRepository = mockk<SettingsRepository>(relaxed = true).also {
            every { it.settings } returns flow {
                if (reads++ == 0) throw IllegalStateException("boom")
                emit(testSettings)
            }
        }
        val vm = SettingsViewModel(flakyRepository, mockManager, SavedStateHandle(), linkParser, gate)
        advanceUntilIdle()
        assertEquals("Load failed: boom", vm.loadError.value)

        vm.retryLoad()
        advanceUntilIdle()

        assertNull(vm.loadError.value)
        assertEquals(testSettings, vm.draft.value)
    }

    @Test
    fun `retryLoad is a no-op once the settings are loaded`() = runTest(testDispatcher) {
        var reads = 0
        val repo = mockk<SettingsRepository>(relaxed = true).also {
            every { it.settings } returns flow { reads++; emit(testSettings) }
        }
        val vm = SettingsViewModel(repo, mockManager, SavedStateHandle(), linkParser, gate)
        advanceUntilIdle()
        vm.retryLoad()
        advanceUntilIdle()
        assertEquals(1, reads)
        assertEquals(testSettings, vm.draft.value)
    }

    @Test
    fun `retryLoad keeps the error shown and starts one read while a retry is pending`() = runTest(testDispatcher) {
        var reads = 0
        val repo = mockk<SettingsRepository>(relaxed = true).also {
            every { it.settings } returns flow {
                if (reads++ == 0) throw IllegalStateException("boom")
                awaitCancellation()
            }
        }
        val vm = SettingsViewModel(repo, mockManager, SavedStateHandle(), linkParser, gate)
        advanceUntilIdle()

        vm.retryLoad()
        vm.retryLoad()
        advanceUntilIdle()

        assertEquals(2, reads)
        // The error screen must stay up while the retry is pending, never a blank window.
        assertEquals("Load failed: boom", vm.loadError.value)
        assertNull(vm.draft.value)
    }

    @Test
    fun `isEditable reflects vpnState kind`() = runTest(testDispatcher) {
        advanceUntilIdle()
        assertTrue(viewModel.isEditable.value)

        val info = TunnelInfo(
            assignedIp = "10.0.0.2",
            prefix = 24,
            serverIp = "1.2.3.4",
            serverPrefix = 24,
            mtu = 1400,
        )
        stateFlow.value = MqvpnState.Connected(info)
        advanceUntilIdle()
        assertFalse(viewModel.isEditable.value)

        stateFlow.value = MqvpnState.Error(MqvpnError.Timeout("Connection timeout"))
        advanceUntilIdle()
        assertTrue(viewModel.isEditable.value)
    }

    // -- autosave draft (Task 7) -------------------------------------------

    @Test
    fun `draft initializes from first emission and ignores later echoes`() = runTest(testDispatcher) {
        advanceUntilIdle()
        assertEquals(testSettings, viewModel.draft.value)
        settingsFlow.value = testSettings.copy(serverAddress = "echo.example.com")
        advanceUntilIdle()
        assertEquals(testSettings, viewModel.draft.value)
    }

    @Test
    fun `update while connected changes neither draft nor storage`() = runTest(testDispatcher) {
        advanceUntilIdle()
        val before = viewModel.draft.value
        stateFlow.value = MqvpnState.Connected(mockk(relaxed = true))
        advanceUntilIdle()
        viewModel.update { it.copy(killSwitch = !it.killSwitch) }
        advanceUntilIdle()
        assertEquals(before, viewModel.draft.value)
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `legacy combo survives an unrelated update byte-identically`() = runTest(testDispatcher) {
        val legacy = testSettings.copy(scheduler = "WLB", redundantEnabled = true, redundantPorts = "443, 8443")
        val repo = mockk<SettingsRepository>(relaxed = true).also {
            every { it.settings } returns MutableStateFlow(legacy)
            coEvery { it.save(any()) } returns Unit
        }
        val vm = SettingsViewModel(repo, mockManager, SavedStateHandle(), linkParser, gate)
        advanceUntilIdle()
        vm.update { it.copy(killSwitch = true) }
        advanceUntilIdle()
        coVerify(exactly = 1) { repo.save(legacy.copy(killSwitch = true)) }
    }

    @Test
    fun `second update while the first save is suspended is not lost`() = runTest(testDispatcher) {
        val gate = CompletableDeferred<Unit>()
        val saved = mutableListOf<DemoSettings>()
        coEvery { mockRepository.save(any()) } coAnswers {
            saved += firstArg<DemoSettings>()
            if (saved.size == 1) gate.await()
        }
        advanceUntilIdle()
        viewModel.update { it.copy(killSwitch = true) }
        advanceUntilIdle()
        viewModel.update { it.copy(insecure = true) }
        advanceUntilIdle()
        gate.complete(Unit)
        advanceUntilIdle()
        assertEquals(testSettings.copy(killSwitch = true, insecure = true), saved.last())
        assertEquals(testSettings.copy(killSwitch = true, insecure = true), viewModel.draft.value)
    }

    @Test
    fun `invalid field blocks every persist until fixed`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.update { it.copy(redundantEnabled = true, redundantPorts = "abc") }
        viewModel.update { it.copy(killSwitch = true) }
        advanceUntilIdle()
        assertTrue(viewModel.draft.value!!.killSwitch)
        assertTrue(viewModel.fieldErrors.value.containsKey("redundantPorts"))
        coVerify(exactly = 0) { mockRepository.save(any()) }

        viewModel.update { it.copy(redundantPorts = "443") }
        advanceUntilIdle()
        assertTrue(viewModel.fieldErrors.value.isEmpty())
        coVerify(exactly = 1) {
            mockRepository.save(testSettings.copy(redundantEnabled = true, redundantPorts = "443", killSwitch = true))
        }
    }

    @Test
    fun `failed autosave surfaces saveError and keeps the draft`() = runTest(testDispatcher) {
        coEvery { mockRepository.save(any()) } throws IllegalStateException("boom")
        advanceUntilIdle()
        viewModel.update { it.copy(killSwitch = true) }
        advanceUntilIdle()
        assertEquals("Save failed: boom", viewModel.saveError.value)
        assertTrue(viewModel.draft.value!!.killSwitch)
    }

    @Test
    fun `flush suspends until the pending write landed and returns when draft is invalid`() = runTest(testDispatcher) {
        val gate = CompletableDeferred<Unit>()
        coEvery { mockRepository.save(any()) } coAnswers { gate.await() }
        advanceUntilIdle()
        viewModel.update { it.copy(killSwitch = true) }
        var flushed = false
        launch { viewModel.flush(); flushed = true }
        advanceUntilIdle()
        assertFalse(flushed)
        gate.complete(Unit)
        advanceUntilIdle()
        assertTrue(flushed)

        viewModel.update { it.copy(serverAddress = "") }
        viewModel.flush()
        coVerify(exactly = 1) { mockRepository.save(any()) }
    }

    @Test
    fun `unparsable address text keeps the draft and flags invalid`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.editAddress("vpn.example:abc")
        advanceUntilIdle()

        assertEquals("repo.example.com", viewModel.draft.value?.serverAddress)
        assertEquals(1234, viewModel.draft.value?.serverPort)
        assertEquals("vpn.example:abc", viewModel.addressText.value)
        assertTrue(viewModel.addressTextInvalid.value)
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `valid address text updates the draft and clears the invalid flag`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.editAddress("vpn.example:abc")
        viewModel.editAddress("vpn.example.com:8443")
        advanceUntilIdle()

        assertEquals("vpn.example.com", viewModel.draft.value?.serverAddress)
        assertEquals(8443, viewModel.draft.value?.serverPort)
        assertFalse(viewModel.addressTextInvalid.value)
    }

    // A process that outlived its activity (the VPN service keeps it alive) hands
    // the recreated ViewModel DataStore's cached settings inside the constructor
    // (viewModelScope runs on Main.immediate); an unconfined Main reproduces that.
    @Test
    fun `settings emitted during construction still set the draft`() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        val vm = SettingsViewModel(mockRepository, mockManager, SavedStateHandle(), linkParser, gate)
        assertNull(vm.loadError.value)
        assertEquals(testSettings, vm.draft.value)
    }

    @Test
    fun `restored address text is replayed onto settings emitted during construction`() {
        Dispatchers.setMain(UnconfinedTestDispatcher())
        val vm = SettingsViewModel(
            mockRepository, mockManager, SavedStateHandle(mapOf("address_text" to "new.example.com:9000")),
            linkParser, gate,
        )
        assertNull(vm.loadError.value)
        assertEquals("new.example.com", vm.draft.value?.serverAddress)
        assertEquals(9000, vm.draft.value?.serverPort)
        // Queued before the save consumer launched; the conflated channel must keep it.
        coVerify { mockRepository.save(match { it.serverAddress == "new.example.com" && it.serverPort == 9000 }) }
    }

    @Test
    fun `restored unparsable address text re-flags invalid after process recreation`() = runTest(testDispatcher) {
        val restored = SettingsViewModel(
            mockRepository, mockManager, SavedStateHandle(mapOf("address_text" to "vpn.example:abc")), linkParser, gate,
        )
        advanceUntilIdle()

        assertEquals("vpn.example:abc", restored.addressText.value)
        assertTrue(restored.addressTextInvalid.value)
    }

    @Test
    fun `restored valid address text is replayed onto the loaded draft`() = runTest(testDispatcher) {
        val restored = SettingsViewModel(
            mockRepository, mockManager, SavedStateHandle(mapOf("address_text" to "new.example.com:9000")), linkParser, gate,
        )
        advanceUntilIdle()

        assertEquals("new.example.com", restored.draft.value?.serverAddress)
        assertEquals(9000, restored.draft.value?.serverPort)
        assertFalse(restored.addressTextInvalid.value)
        coVerify(exactly = 1) {
            mockRepository.save(match { it.serverAddress == "new.example.com" && it.serverPort == 9000 })
        }
    }

    // -- connection link -----------------------------------------------------

    private val link = MqvpnLink("203.0.113.5", 8443, "newkey", PIN)
    private val ok = LinkParse.Ok(link)

    private fun offerOk() {
        parsed = ok
        viewModel.offerLink("x")
    }

    private fun confirmPrompt(pinned: Boolean = true) =
        LinkPrompt.Confirm("203.0.113.5:8443", pinned)

    @Test
    fun `a pinned link prompts and applies the server on confirm`() = runTest(testDispatcher) {
        advanceUntilIdle()
        offerOk()
        assertEquals(confirmPrompt(), viewModel.linkPrompt.value)
        assertEquals(testSettings, viewModel.draft.value)

        viewModel.confirmLink()
        advanceUntilIdle()

        assertEquals(testSettings.withLink(link), viewModel.draft.value)
        coVerify(exactly = 1) { mockRepository.save(testSettings.withLink(link)) }
        assertNull(viewModel.linkPrompt.value)
    }

    @Test
    fun `a link without a pin shows certificate verification and clears the pin`() = runTest(testDispatcher) {
        settingsFlow.value = testSettings.copy(serverPin = PIN)
        advanceUntilIdle()
        parsed = LinkParse.Ok(link.copy(pin = ""))
        viewModel.offerLink("x")
        assertEquals(confirmPrompt(pinned = false), viewModel.linkPrompt.value)

        viewModel.confirmLink()
        advanceUntilIdle()

        assertEquals("", viewModel.draft.value!!.serverPin)
        assertFalse(viewModel.draft.value!!.insecure)
        assertNull(viewModel.linkPrompt.value)
    }

    @Test
    fun `an invalid link changes nothing and the message has no link text`() = runTest(testDispatcher) {
        advanceUntilIdle()
        parsed = LinkParse.Invalid

        viewModel.offerLink("mqvpn://h?key=SECRET&PIN=x")

        val prompt = viewModel.linkPrompt.value as LinkPrompt.Rejected
        assertEquals("This is not a valid mqvpn link", prompt.message)
        assertFalse(prompt.message.contains("SECRET"))
        assertFalse(prompt.message.contains("mqvpn://"))
        assertEquals(testSettings, viewModel.draft.value)
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `a key with edge whitespace is rejected`() = runTest(testDispatcher) {
        advanceUntilIdle()
        for (key in listOf(" k", "k\n")) {
            parsed = LinkParse.Ok(link.copy(authKey = key))
            viewModel.offerLink("x")
            assertEquals(
                LinkPrompt.Rejected("This link's access key can't be used in the app"),
                viewModel.linkPrompt.value,
            )
            viewModel.dismissLink()
        }
        assertEquals(testSettings, viewModel.draft.value)
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `an unusable key is rejected`() = runTest(testDispatcher) {
        advanceUntilIdle()
        parsed = LinkParse.UnusableKey
        viewModel.offerLink("x")
        assertEquals(
            LinkPrompt.Rejected("This link's access key can't be used in the app"),
            viewModel.linkPrompt.value,
        )
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `pasted text is trimmed before parsing`() = runTest(testDispatcher) {
        val seen = mutableListOf<String>()
        val vm = SettingsViewModel(
            mockRepository, mockManager, SavedStateHandle(), { seen += it; ok }, gate,
        )
        advanceUntilIdle()
        vm.offerLink("  L \n")
        assertEquals(listOf("L"), seen)
    }

    @Test
    fun `dismiss changes nothing`() = runTest(testDispatcher) {
        advanceUntilIdle()
        offerOk()
        viewModel.dismissLink()
        advanceUntilIdle()
        assertNull(viewModel.linkPrompt.value)
        assertEquals(testSettings, viewModel.draft.value)
        coVerify(exactly = 0) { mockRepository.save(any()) }
        // A later confirm has nothing pending.
        viewModel.confirmLink()
        advanceUntilIdle()
        assertEquals(testSettings, viewModel.draft.value)
    }

    @Test
    fun `a second link while the prompt shows is ignored and the first is applied`() = runTest(testDispatcher) {
        advanceUntilIdle()
        offerOk()
        parsed = LinkParse.Ok(link.copy(authKey = "otherkey", pin = "B".repeat(43)))
        viewModel.offerLink("y")
        assertEquals(confirmPrompt(), viewModel.linkPrompt.value)

        viewModel.confirmLink()
        advanceUntilIdle()

        assertEquals("newkey", viewModel.draft.value!!.authKey)
        assertEquals(PIN, viewModel.draft.value!!.serverPin)
    }

    @Test
    fun `a link offered while a rejection shows is ignored`() = runTest(testDispatcher) {
        advanceUntilIdle()
        parsed = LinkParse.Invalid
        viewModel.offerLink("x")
        val shown = viewModel.linkPrompt.value
        parsed = ok
        viewModel.offerLink("y")
        assertEquals(shown, viewModel.linkPrompt.value)
        assertTrue(viewModel.linkPrompt.value is LinkPrompt.Rejected)
    }

    @Test
    fun `a link offered while connected prompts but cannot be applied`() = runTest(testDispatcher) {
        advanceUntilIdle()
        val states = listOf(
            MqvpnState.Connected(mockk(relaxed = true)),
            MqvpnState.Connecting,
            MqvpnState.Reconnecting(ReconnectInfo(3)),
        )
        for (st in states) {
            stateFlow.value = st
            advanceUntilIdle()
            offerOk()
            assertEquals(confirmPrompt(), viewModel.linkPrompt.value)

            viewModel.confirmLink()
            advanceUntilIdle()

            assertEquals(confirmPrompt().copy(error = "Disconnect first"), viewModel.linkPrompt.value)
            assertEquals(testSettings, viewModel.draft.value)
            viewModel.dismissLink()
        }
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `confirm during a connect request changes nothing`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.editAddress("typed.example.com:1")
        advanceUntilIdle()
        viewModel.toggleKeyShown()
        offerOk()
        gate.begin()

        viewModel.confirmLink()

        assertEquals(confirmPrompt().copy(error = "Disconnect first"), viewModel.linkPrompt.value)
        assertEquals("typed.example.com:1", viewModel.addressText.value)
        assertTrue(viewModel.keyShown.value)
        advanceUntilIdle()
        assertEquals("typed.example.com", viewModel.draft.value!!.serverAddress)
        assertEquals("", viewModel.draft.value!!.serverPin)
        coVerify(exactly = 0) { mockRepository.save(match { it.serverPin == PIN }) }
    }

    @Test
    fun `an edit right after the gate closes is refused`() = runTest(testDispatcher) {
        advanceUntilIdle()
        gate.begin()
        assertFalse(viewModel.update { it.copy(killSwitch = true) })
        assertEquals(testSettings, viewModel.draft.value)
    }

    @Test
    fun `confirm right after the gate opens applies`() = runTest(testDispatcher) {
        advanceUntilIdle()
        offerOk()
        gate.begin()
        advanceUntilIdle()
        assertFalse(viewModel.isEditable.value)
        gate.end()

        viewModel.confirmLink()
        advanceUntilIdle()

        assertEquals(testSettings.withLink(link), viewModel.draft.value)
        assertNull(viewModel.linkPrompt.value)
    }

    @Test
    fun `confirm with another invalid setting changes nothing and names it`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.update { it.copy(reorderEnabled = true, reorderPorts = "") }
        val before = viewModel.draft.value
        offerOk()

        viewModel.confirmLink()
        advanceUntilIdle()

        val prompt = viewModel.linkPrompt.value as LinkPrompt.Confirm
        assertTrue(prompt.error!!.startsWith("Fix this in Settings first: "))
        assertTrue(prompt.error.contains("port"))
        assertEquals(before, viewModel.draft.value)
        coVerify(exactly = 0) { mockRepository.save(any()) }
    }

    @Test
    fun `applying clears an in-progress address edit, also after state restore`() = runTest(testDispatcher) {
        val handle = SavedStateHandle()
        val vm = SettingsViewModel(mockRepository, mockManager, handle, linkParser, gate)
        advanceUntilIdle()
        vm.editAddress("typed.example.com:1")
        advanceUntilIdle()
        parsed = ok
        vm.offerLink("x")

        vm.confirmLink()
        advanceUntilIdle()

        assertNull(vm.addressText.value)
        assertEquals("203.0.113.5", vm.draft.value!!.serverAddress)

        settingsFlow.value = vm.draft.value!!
        val restored = SettingsViewModel(mockRepository, mockManager, handle, linkParser, gate)
        advanceUntilIdle()
        assertEquals("203.0.113.5", restored.draft.value!!.serverAddress)
    }

    @Test
    fun `applying clears an unparsable address edit`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.editAddress("not a host!!")
        advanceUntilIdle()
        assertTrue(viewModel.addressTextInvalid.value)
        offerOk()

        viewModel.confirmLink()
        advanceUntilIdle()

        assertFalse(viewModel.addressTextInvalid.value)
        assertNull(viewModel.addressText.value)
    }

    @Test
    fun `applying hides a shown key`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.toggleKeyShown()
        assertTrue(viewModel.keyShown.value)
        offerOk()

        viewModel.confirmLink()
        advanceUntilIdle()

        assertFalse(viewModel.keyShown.value)
    }

    @Test
    fun `a failed save keeps the prompt open with a fixed message`() = runTest(testDispatcher) {
        advanceUntilIdle()
        coEvery { mockRepository.save(any()) } throws IOException("SENTINEL")
        offerOk()

        val before = viewModel.draft.value

        viewModel.confirmLink()
        advanceUntilIdle()

        assertEquals(
            confirmPrompt().copy(busy = false, error = "Couldn't save the server. Try again."),
            viewModel.linkPrompt.value,
        )
        assertEquals(before, viewModel.draft.value)

        coEvery { mockRepository.save(any()) } returns Unit
        viewModel.confirmLink()
        advanceUntilIdle()
        assertNull(viewModel.linkPrompt.value)
        assertNotEquals(before, viewModel.draft.value)
    }

    @Test
    fun `cancelling after a failed save leaves the settings as they were`() = runTest(testDispatcher) {
        advanceUntilIdle()
        coEvery { mockRepository.save(any()) } throws IOException("SENTINEL")
        offerOk()
        val before = viewModel.draft.value

        viewModel.confirmLink()
        advanceUntilIdle()
        viewModel.dismissLink()

        assertNull(viewModel.linkPrompt.value)
        assertEquals(before, viewModel.draft.value)
    }

    @Test
    fun `a failed save puts an unparsable address edit back`() = runTest(testDispatcher) {
        advanceUntilIdle()
        viewModel.editAddress("not a host!!")
        advanceUntilIdle()
        coEvery { mockRepository.save(any()) } throws IOException("SENTINEL")
        offerOk()

        viewModel.confirmLink()
        advanceUntilIdle()

        assertEquals("not a host!!", viewModel.addressText.value)
        assertTrue(viewModel.addressTextInvalid.value)
    }

    @Test
    fun `an edit waiting to be saved is still saved after a failed link save`() = runTest(testDispatcher) {
        val firstSave = CompletableDeferred<Unit>()
        val saved = mutableListOf<DemoSettings>()
        var calls = 0
        coEvery { mockRepository.save(any()) } coAnswers {
            val d = firstArg<DemoSettings>()
            calls += 1
            if (calls == 1) firstSave.await()
            if (d.serverPin.isNotEmpty()) throw IOException("SENTINEL")
            saved += d
        }
        advanceUntilIdle()
        viewModel.update { it.copy(killSwitch = true) }
        advanceUntilIdle()
        viewModel.update { it.copy(authKey = "typed") }
        offerOk()
        viewModel.confirmLink()
        advanceUntilIdle()
        firstSave.complete(Unit)
        advanceUntilIdle()

        val typed = testSettings.copy(killSwitch = true, authKey = "typed")
        assertEquals(typed, viewModel.draft.value)
        assertEquals(typed, saved.last())
    }

    @Test
    fun `a link offered before the settings load is kept until they do`() = runTest(testDispatcher) {
        val emitter = MutableSharedFlow<DemoSettings>()
        val repo = mockk<SettingsRepository>(relaxed = true).also {
            every { it.settings } returns emitter
            coEvery { it.save(any()) } returns Unit
        }
        parsed = ok
        val vm = SettingsViewModel(repo, mockManager, SavedStateHandle(), linkParser, gate)
        advanceUntilIdle()

        vm.offerLink("x")
        assertEquals(confirmPrompt(), vm.linkPrompt.value)
        vm.confirmLink()
        advanceUntilIdle()
        assertEquals(confirmPrompt(), vm.linkPrompt.value)
        coVerify(exactly = 0) { repo.save(any()) }

        emitter.emit(testSettings)
        advanceUntilIdle()
        vm.confirmLink()
        advanceUntilIdle()

        assertEquals(testSettings.withLink(link), vm.draft.value)
        assertNull(vm.linkPrompt.value)
    }

    @Test
    fun `the pin survives edits to the address, the key and an unrelated setting`() = runTest(testDispatcher) {
        val saved = mutableListOf<DemoSettings>()
        coEvery { mockRepository.save(any()) } coAnswers { saved += firstArg<DemoSettings>() }
        advanceUntilIdle()
        offerOk()
        viewModel.confirmLink()
        advanceUntilIdle()

        viewModel.editAddress("other.example.com:443")
        viewModel.update { it.copy(authKey = "typed") }
        viewModel.update { it.copy(killSwitch = true) }
        advanceUntilIdle()

        assertEquals(PIN, viewModel.draft.value!!.serverPin)
        assertEquals(PIN, saved.last().serverPin)
        assertEquals("other.example.com", saved.last().serverAddress)
        assertEquals("typed", saved.last().authKey)
        assertTrue(saved.last().killSwitch)
    }

    @Test
    fun `removing the pin clears only the pin`() = runTest(testDispatcher) {
        advanceUntilIdle()
        offerOk()
        viewModel.confirmLink()
        advanceUntilIdle()

        assertTrue(viewModel.update { it.copy(serverPin = "") })
        advanceUntilIdle()

        val d = viewModel.draft.value!!
        assertEquals("", d.serverPin)
        assertEquals("203.0.113.5", d.serverAddress)
        assertEquals(8443, d.serverPort)
        assertEquals("newkey", d.authKey)
        assertFalse(d.insecure)
    }
}
