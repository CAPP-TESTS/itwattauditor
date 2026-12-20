package it.capptests.itwattauditor

import android.os.Build
import org.json.JSONArray
import org.json.JSONObject

/**
 * Describes the errors of the failed steps for the export, so that the cause can be analysed without
 * the logcat, e.g. on devices whose TEE doesn't produce hardware key attestations:
 * - class and message of the error and of its causes;
 * - the errors suppressed by a fallback, e.g. the StrongBox or app attest key generation which failed
 *   before the TEE or plain key generation;
 * - on Android 13 or later, the details of [android.security.KeyStoreException]: the numeric error code
 *   (KeyMint `ErrorCode` or Keystore `ResponseCode`), whether the failure is transient or a system error,
 *   and the retry policy;
 * - the first frames of each stack trace.
 */
object ErrorReport {

    private const val MAX_FRAMES = 12
    private const val MAX_DEPTH = 8

    /**
     * @return the JSON description of the error, its causes and suppressed errors.
     */
    fun describe(error: Throwable): JSONObject = describe(error, 0)

    /**
     * @return a short text for the screen: class and message of the error and of its causes, with the
     * Keystore error code when available.
     */
    fun summary(error: Throwable): String {
        val lines = mutableListOf<String>()
        var current: Throwable? = error
        var depth = 0
        while (current != null && depth < MAX_DEPTH) {
            val code = keyStoreCode(current)?.let { " [Keystore code $it]" } ?: ""
            val prefix = if (depth == 0) "" else "caused by "
            lines += "$prefix${current.javaClass.simpleName}: ${current.message}$code"
            current = current.cause?.takeIf { it !== current }
            depth++
        }
        if (error.suppressed.isNotEmpty()) {
            lines += "after: " + error.suppressed.joinToString("; ") { "${it.javaClass.simpleName}: ${it.message}" }
        }
        return lines.joinToString("\n")
    }

    private fun describe(error: Throwable, depth: Int): JSONObject {
        val json = JSONObject()
            .put("class", error.javaClass.name)
            .put("message", error.message ?: JSONObject.NULL)
        keyStoreDetails(error)?.let { json.put("keyStore", it) }
        json.put("stackTrace", JSONArray(error.stackTrace.take(MAX_FRAMES).map { it.toString() }))
        if (depth < MAX_DEPTH) {
            error.cause?.takeIf { it !== error }?.let { json.put("cause", describe(it, depth + 1)) }
            if (error.suppressed.isNotEmpty()) {
                json.put("suppressed", JSONArray(error.suppressed.map { describe(it, depth + 1) }))
            }
        }
        return json
    }

    private fun keyStoreCode(error: Throwable): Int? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU && error is android.security.KeyStoreException) {
            error.numericErrorCode
        } else {
            null
        }

    private fun keyStoreDetails(error: Throwable): JSONObject? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU || error !is android.security.KeyStoreException) {
            return null
        }
        return JSONObject()
            .put("numericErrorCode", error.numericErrorCode)
            .put("isTransientFailure", error.isTransientFailure)
            .put("isSystemError", error.isSystemError)
            .put("requiresUserAuthentication", error.requiresUserAuthentication())
            .put("retryPolicy", error.retryPolicy)
    }
}
