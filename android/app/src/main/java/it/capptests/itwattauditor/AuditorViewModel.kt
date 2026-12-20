package it.capptests.itwattauditor

import android.app.Application
import android.content.Context
import android.util.Base64
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.security.SecureRandom

/**
 * Test flows of the IT-Wallet hardware key attestation fallback, without Play Integrity:
 * 1. registration: GET /api/challenge, hardware key attested by the app attest key with the challenge,
 *    POST /api/register, which returns the registration token pinning the keys and the device state;
 * 2. assertion: GET /api/challenge, client data with the challenge signed by the hardware key, fresh key
 *    attestation with the SHA-256 hex digest of the client data, POST /api/assert;
 * 3. local attestation: a key attestation with a random challenge, without backend, only to export it.
 * A step which fails with an error is recorded too, with the error, the phase where it occurred and the
 * data generated before, so that it can be exported, see [ErrorReport].
 */
class AuditorViewModel(application: Application) : AndroidViewModel(application) {

    private val prefs = application.getSharedPreferences("settings", Context.MODE_PRIVATE)
    val engine = AttestationEngine(application)
    val records = RecordStore(application)

    var serverUrl by mutableStateOf(prefs.getString(KEY_SERVER_URL, null) ?: BuildConfig.DEFAULT_SERVER_URL)
        private set
    var registration by mutableStateOf(prefs.getString(KEY_REGISTRATION, null))
        private set
    var busy by mutableStateOf(false)
        private set
    var lastTitle by mutableStateOf("")
        private set
    var lastOutcome by mutableStateOf<Boolean?>(null)
        private set
    var lastOutput by mutableStateOf("")
        private set
    var recordCount by mutableStateOf(records.list().size)
        private set

    fun updateServerUrl(value: String) {
        serverUrl = value
        prefs.edit().putString(KEY_SERVER_URL, value.trim()).apply()
    }

    fun register() = run("Registration", "register") { step ->
        val client = BackendClient(serverUrl)
        step.phase = PHASE_CHALLENGE
        val challenge = fetchChallenge(client)
        step.challenge = challenge
        step.phase = PHASE_KEY_GENERATION
        val attestation = engine.generateRegistration(challenge)
        step.attestation = attestation
        val certificates = StepRecord.encodeChain(attestation.chain)
        val request = JSONObject()
            .put("challenge", challenge)
            .put("certificates", JSONArray(certificates))
        step.request = request
        step.phase = PHASE_BACKEND
        val response = client.post("/api/register", request)
        val ok = response.status == 200 && response.body.optBoolean("ok")
        if (ok) {
            registration = response.body.getString("registration")
            prefs.edit().putString(KEY_REGISTRATION, registration).apply()
        }
        save("register", challenge, certificates, attestation, request, response)
        ok to summary(attestation, response)
    }

    fun assert() = run("Assertion (hardware key attestation fallback)", "assert") { step ->
        val token = registration ?: error("Register the device first")
        check(engine.isRegistered()) { "The hardware key is missing, register the device again" }
        val client = BackendClient(serverUrl)
        step.phase = PHASE_CHALLENGE
        val challenge = fetchChallenge(client)
        val clientData = JSONObject()
            .put("challenge", challenge)
            .put("purpose", "itwattauditor-assertion")
            .put("timestamp", RecordStore.now())
            .toString()
        step.phase = PHASE_SIGNATURE
        val signature = Base64.encodeToString(engine.sign(clientData.toByteArray(Charsets.UTF_8)), Base64.NO_WRAP)
        val requestHash = AttestationEngine.sha256Hex(clientData.toByteArray(Charsets.UTF_8))
        step.challenge = requestHash
        step.phase = PHASE_KEY_GENERATION
        val attestation = engine.generateFreshAttestation(requestHash)
        step.attestation = attestation
        val certificates = StepRecord.encodeChain(attestation.chain)
        val request = JSONObject()
            .put("registration", token)
            .put("clientData", clientData)
            .put("signature", signature)
            .put("certificates", JSONArray(certificates))
        step.request = request
        step.phase = PHASE_BACKEND
        val response = client.post("/api/assert", request)
        save("assert", requestHash, certificates, attestation, request, response)
        (response.status == 200 && response.body.optBoolean("ok")) to summary(attestation, response)
    }

    fun localAttestation() = run("Local attestation (no backend)", "local") { step ->
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
            .joinToString("") { "%02x".format(it) }
        step.challenge = challenge
        step.phase = PHASE_KEY_GENERATION
        // With a registration the fresh attestation is signed by the attest key, as for the assertions
        val attestation = if (engine.isRegistered()) {
            engine.generateFreshAttestation(challenge)
        } else {
            engine.generateRegistration(challenge).also { engine.reset() }
        }
        step.attestation = attestation
        val certificates = StepRecord.encodeChain(attestation.chain)
        save("local", challenge, certificates, attestation, null, null)
        true to JSONObject()
            .put("challenge", challenge)
            .put("details", details(attestation))
            .put("note", "Not verified: export the ZIP to inspect the chain")
            .toString(2)
    }

    fun reset() = run("Reset", null) {
        engine.reset()
        registration = null
        prefs.edit().remove(KEY_REGISTRATION).apply()
        records.clear()
        true to "Keys, registration and recorded chains deleted"
    }

    fun deviceInfo(): JSONObject = ChainExporter.deviceInfo(engine)

    private fun fetchChallenge(client: BackendClient): String {
        val response = client.get("/api/challenge")
        return response.body.optString("challenge").takeIf { response.status == 200 && it.isNotEmpty() }
            ?: error("Challenge request failed (HTTP ${response.status}): ${response.body.optString("error")}")
    }

    private fun details(attestation: AttestationEngine.Attestation) = JSONObject()
        .put("usedAttestKey", attestation.usedAttestKey)
        .put("strongBox", attestation.strongBox)
        .put("fallbackReason", attestation.fallbackReason ?: JSONObject.NULL)
        .put("fallbackError", attestation.fallbackError?.let { ErrorReport.describe(it) } ?: JSONObject.NULL)
        .put("certificates", attestation.chain.size)

    /**
     * Records a step which failed with [error], with the data generated before it.
     */
    private fun saveFailure(type: String, step: Step, error: Throwable) {
        val attestation = step.attestation
        records.add(
            StepRecord(
                id = RecordStore.newId("$type-failed"),
                type = type,
                createdAt = RecordStore.now(),
                challenge = step.challenge,
                chain = attestation?.let { StepRecord.encodeChain(it.chain) } ?: emptyList(),
                details = attestation?.let { details(it) } ?: JSONObject(),
                request = step.request,
                response = null,
                httpStatus = null,
                phase = step.phase,
                error = ErrorReport.describe(error),
            )
        )
    }

    private fun save(
        type: String,
        challenge: String,
        certificates: List<String>,
        attestation: AttestationEngine.Attestation,
        request: JSONObject?,
        response: BackendClient.Response?,
    ) {
        records.add(
            StepRecord(
                id = RecordStore.newId(type),
                type = type,
                createdAt = RecordStore.now(),
                challenge = challenge,
                chain = certificates,
                details = details(attestation),
                request = request,
                response = response?.body,
                httpStatus = response?.status,
            )
        )
    }

    private fun summary(attestation: AttestationEngine.Attestation, response: BackendClient.Response) =
        JSONObject()
            .put("httpStatus", response.status)
            .put("device", details(attestation))
            .put("backend", response.body.also { it.remove("registration") })
            .toString(2)

    /**
     * The progress of a step, recorded if the step fails.
     */
    private class Step {
        var phase = PHASE_START
        var challenge = ""
        var attestation: AttestationEngine.Attestation? = null
        var request: JSONObject? = null
    }

    /**
     * Runs a step in the background. If it fails with an error and [type] is not null, the failed step is
     * recorded, so that it can be exported.
     */
    private fun run(title: String, type: String?, block: suspend (Step) -> Pair<Boolean, String>) {
        if (busy) return
        busy = true
        lastTitle = title
        lastOutcome = null
        lastOutput = "…"
        viewModelScope.launch {
            val step = Step()
            val (ok, output) = try {
                withContext(Dispatchers.IO) { block(step) }
            } catch (e: Exception) {
                val saved = type != null && runCatching {
                    withContext(Dispatchers.IO) { saveFailure(type, step, e) }
                }.isSuccess
                val note = if (saved) "\n\nPhase: ${step.phase}. Recorded: export the ZIP to share the details." else ""
                false to ErrorReport.summary(e) + note
            }
            lastOutcome = ok
            lastOutput = output
            recordCount = records.list().size
            busy = false
        }
    }

    companion object {
        private const val PHASE_START = "start"
        private const val PHASE_CHALLENGE = "challenge"
        private const val PHASE_SIGNATURE = "signature"
        private const val PHASE_KEY_GENERATION = "key generation"
        private const val PHASE_BACKEND = "backend request"
        private const val KEY_SERVER_URL = "serverUrl"
        private const val KEY_REGISTRATION = "registration"
    }
}
