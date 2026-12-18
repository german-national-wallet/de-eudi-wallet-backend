package de.eudiwallet.backend.mdvm

import at.asitplus.attestation.AttestationResult
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.AttestationKeyDescription
import at.asitplus.attestation.android.AuthorizationList
import at.asitplus.attestation.android.parseHex
import at.asitplus.attestation.canonicalize
import at.asitplus.signum.indispensable.AndroidKeystoreAttestation
import at.asitplus.signum.indispensable.IosHomebrewAttestation
import at.asitplus.signum.indispensable.pki.X509Certificate
import at.asitplus.signum.indispensable.toCryptoPublicKey
import ch.veehait.devicecheck.appattest.assertion.Assertion
import ch.veehait.devicecheck.appattest.attestation.ValidatedAttestation
import com.vdurmont.semver4j.Semver
import com.vdurmont.semver4j.SemverException
import de.eudiwallet.backend.mdvm.AndroidAttestationDetails.Companion.toAndroidAttestationDetails
import de.eudiwallet.backend.shared.crypto.fromBase64
import de.eudiwallet.backend.shared.crypto.toBase64
import de.eudiwallet.backend.shared.json.toPostgresJson
import de.eudiwallet.backend.shared.mdvmtoken.MdvmAccountId
import de.eudiwallet.backend.shared.telemetry.TelemetryService
import io.github.oshai.kotlinlogging.KotlinLogging
import io.r2dbc.postgresql.codec.Json
import org.springframework.stereotype.Service
import java.security.interfaces.ECPublicKey
import java.time.LocalDate
import java.time.YearMonth
import java.util.UUID
import kotlin.coroutines.cancellation.CancellationException

private val HARDWARE_SECURITY_LEVELS =
    setOf(
        AttestationKeyDescription.SecurityLevel.TRUSTED_ENVIRONMENT,
        AttestationKeyDescription.SecurityLevel.STRONGBOX,
    )

@Service
@Suppress("TooGenericExceptionCaught", "TooManyFunctions")
class MdvmService(
    private val makoto: Makoto,
    private val mdvmAnalyticsRepository: MdvmAnalyticsRepository,
    private val telemetryService: TelemetryService,
    private val iosConfig: IOSIntegrityConfig,
    private val androidConfig: AndroidIntegrityConfig,
) {
    private val log = KotlinLogging.logger {}

    suspend fun verifyAndroidKeyAttestation(
        keyAttestationCertificateChain: List<String>,
        expectedNonce: ByteArray,
        skipIntegrityChecks: SkipIntegrityChecks,
    ): AndroidDeviceAttestationData? =
        telemetryService.withSpan("MdvmService.verifyAndroidKeyAttestation") {
            if (skipIntegrityChecks.skipKeyAttestation) {
                if (!androidConfig.allowSkipKeyAttestation) {
                    throw SkipIntegrityChecksNotAllowedException(skipIntegrityChecks)
                }
                null
            } else {
                verifiedAndroidAttestationData(keyAttestationCertificateChain, expectedNonce)
            }
        }

    private fun decodeCertificateChain(keyAttestationCertificateChain: List<String>) =
        try {
            keyAttestationCertificateChain.map {
                X509Certificate.decodeFromByteArray(it.fromBase64())
                    ?: throw AndroidKeyAttestationException.InvalidKeyCertificateException()
            }
        } catch (ex: IllegalArgumentException) {
            throw AndroidKeyAttestationException.InvalidKeyCertificateException(ex)
        }

    private suspend fun verifiedAndroidAttestationData(
        keyAttestationCertificateChain: List<String>,
        expectedNonce: ByteArray,
    ): AndroidDeviceAttestationData {
        val attestation = AndroidKeystoreAttestation(decodeCertificateChain(keyAttestationCertificateChain))
        val keyAttestationResponse =
            telemetryService.withSpan("Makoto.verifyKeyAttestation") {
                makoto.verifyKeyAttestation(attestation, expectedNonce)
            }

        when (val details = keyAttestationResponse.details) {
            is AttestationResult.Android.Verified -> {
                val attestedKey =
                    keyAttestationResponse.attestedPublicKey as? ECPublicKey
                        ?: throw AndroidKeyAttestationException.AttestedKeyNotFoundException(keyAttestationResponse)
                return AndroidDeviceAttestationData(
                    details.androidAttestationExtension.toAndroidAttestationDetails(
                        androidConfig.allowSoftwareKeyAttestation,
                    ),
                    attestedKey,
                )
            }

            is AttestationResult.Error -> {
                val debugInfo = runCatching { makoto.collectDebugInfo(attestation, expectedNonce).serializeCompact() }
                throw AndroidKeyAttestationException.AttestationError(
                    keyAttestationResponse.details as AttestationResult.Error,
                    debugInfo.getOrElse { "debug info unavailable" },
                )
            }

            else -> {
                throw AndroidKeyAttestationException.WrongAttestationResult(keyAttestationResponse.details)
            }
        }
    }

    suspend fun verifyIosDeviceAttestation(
        deviceAttestation: String,
        publicKey: ECPublicKey,
        expectedNonce: ByteArray,
        skipIntegrityChecks: SkipIntegrityChecks,
    ): IosDeviceAttestationData? =
        telemetryService.withSpan("MdvmService.verifyIosDeviceAttestation") {
            if (skipIntegrityChecks.skipKeyAttestation) {
                if (!iosConfig.allowSkipKeyAttestation) {
                    throw SkipIntegrityChecksNotAllowedException(skipIntegrityChecks)
                }
                return@withSpan null
            }
            val decodedAttestation =
                try {
                    deviceAttestation.fromBase64()
                } catch (ex: Exception) {
                    throw IosKeyAttestationException.MalformedAttestation(deviceAttestation, ex)
                }

            val attestation = IosHomebrewAttestation(decodedAttestation, buildIosClientData(publicKey, expectedNonce))
            val keyAttestationResult =
                telemetryService.withSpan("Makoto.verifyKeyAttestation") {
                    makoto.verifyKeyAttestation(attestation, expectedNonce)
                }

            when (keyAttestationResult.details) {
                is AttestationResult.IOS.Verified -> {
                    val attestedKey =
                        (keyAttestationResult.attestedPublicKey as? ECPublicKey)
                            ?: throw IosKeyAttestationException.AttestedKeyNotFoundException(keyAttestationResult)
                    IosDeviceAttestationData(
                        (keyAttestationResult.details as AttestationResult.IOS.Verified).attestation.canonicalize(),
                        attestedKey,
                    )
                }

                is AttestationResult.Error -> {
                    val debugInfo =
                        runCatching { makoto.collectDebugInfo(attestation, expectedNonce).serializeCompact() }
                    throw IosKeyAttestationException.AttestationError(
                        keyAttestationResult.details as AttestationResult.Error,
                        debugInfo.getOrElse { "debug info unavailable" },
                    )
                }

                else -> {
                    throw IosKeyAttestationException.WrongAttestationResult(keyAttestationResult.details)
                }
            }
        }

    suspend fun verifyIosDeviceAssertion(
        deviceAttestation: ValidatedAttestation?,
        deviceAssertion: String,
        publicKey: ECPublicKey,
        expectedNonce: ByteArray,
        previousCounter: Long,
        skipIntegrityChecks: SkipIntegrityChecks,
    ): IosDeviceAssertionData? =
        telemetryService.withSpan("MdvmService.verifyIosDeviceAssertion") {
            if (skipIntegrityChecks.skipKeyAttestation) {
                if (!iosConfig.allowSkipKeyAttestation) {
                    throw SkipIntegrityChecksNotAllowedException(skipIntegrityChecks)
                }
                return@withSpan null
            }
            if (deviceAttestation == null) {
                throw IosKeyAttestationException.MissingAttestation()
            }
            val decodedAssertion =
                try {
                    deviceAssertion.fromBase64()
                } catch (ex: Exception) {
                    throw IosKeyAttestationException.MalformedAssertion(deviceAssertion, ex)
                }
            val assertionResult: Result<Assertion> =
                telemetryService.withSpan("Makoto.Ios.verifyAssertion") {
                    makoto.ios.validateAssertionOverChallenge(
                        validatedAttestation = deviceAttestation,
                        assertion = decodedAssertion,
                        expectedChallenge = buildIosClientData(publicKey, expectedNonce),
                        lastSeenCounter = previousCounter,
                    )
                }
            if (assertionResult.isSuccess) {
                IosDeviceAssertionData(assertionResult.getOrThrow().authenticatorData.signCount)
            } else {
                throw IosKeyAttestationException.DeviceAssertionError(
                    assertionResult.exceptionOrNull(),
                )
            }
        }

    fun logCounterJumpIfRequired(
        mdvmAccountId: MdvmAccountId,
        previousCounter: Long?,
        newCounter: Long?,
    ) {
        if (previousCounter == null ||
            newCounter == null ||
            newCounter - previousCounter < iosConfig.counterJumpLoggingThreshold
        ) {
            return
        }
        log.atWarn {
            message = "Unexpected iOS assertion counter jump"
            payload =
                mapOf(
                    "mdvm.security_event" to "IOS_ASSERTION_COUNTER_JUMP",
                    "mdvm.account_id" to mdvmAccountId.toString(),
                    "mdvm.previous_assertion_counter" to previousCounter,
                    "mdvm.new_assertion_counter" to newCounter,
                )
        }
    }

    private fun buildIosClientData(
        publicKey: ECPublicKey,
        expectedNonce: ByteArray,
    ): ByteArray {
        val keyAsCryptoPublicKey =
            try {
                publicKey.toCryptoPublicKey().getOrThrow()
            } catch (ex: Exception) {
                throw MalformedPublicKey(publicKey.toString(), ex)
            }
        return IosHomebrewAttestation.ClientData(keyAsCryptoPublicKey, expectedNonce).prepareDigestInput()
    }

    suspend fun saveMdvmAnalytics(
        operationName: String,
        authChallenge: String,
        skipIntegrityChecks: SkipIntegrityChecks,
        request: Json,
        exceptionDetails: Map<String, String>?,
    ): Unit =
        telemetryService.withSpan("MdvmService.saveMdvmAnalytics") {
            try {
                mdvmAnalyticsRepository.save(
                    MdvmAnalyticsEntity(
                        id = UUID.randomUUID(),
                        operationName = operationName,
                        authChallenge = authChallenge,
                        skipIntegrityChecks = skipIntegrityChecks.value(),
                        request = request,
                        exceptionDetails = exceptionDetails?.toPostgresJson(),
                    ),
                )
            } catch (ex: CancellationException) {
                throw ex
            } catch (ex: Throwable) {
                log.warn(ex) { "Unable to save analytics data for $operationName" }
            }
        }

    fun verifyAndroidDeviceProperties(
        attestedDetails: AndroidAttestationDetails,
        deviceClass: AndroidDeviceInfo,
        storedDetails: AndroidAttestationDetails?,
    ) {
        verifyAndroidKeyStorage(attestedDetails)
        verifyAndroidSystemIntegrity(attestedDetails)
        verifyAndroidOsVersion(attestedDetails)
        verifyAndroidPatchLevel(attestedDetails)
        verifyAndroidApplication(attestedDetails.packageInfo)
        storedDetails?.let { verifyAndroidDevicePlausibility(attestedDetails, it) }
        verifyAndroidVulnerableDeviceClass(attestedDetails)
        verifyAndroidDeviceInfo(attestedDetails, deviceClass)
    }

    private fun verifyAndroidKeyStorage(details: AndroidAttestationDetails) {
        if (androidConfig.allowSoftwareKeyAttestation) {
            return
        }
        if (details.attestationSecurityLevel !in HARDWARE_SECURITY_LEVELS ||
            details.keyMintSecurityLevel !in HARDWARE_SECURITY_LEVELS
        ) {
            throw AndroidKeyAttestationException.SecurityLevelViolation(
                details.attestationSecurityLevel,
                details.keyMintSecurityLevel,
            )
        }
        if (details.origin != AuthorizationList.Origin.GENERATED) {
            throw AndroidKeyAttestationException.KeyNotGenerated(details.origin)
        }
    }

    private fun verifyAndroidSystemIntegrity(details: AndroidAttestationDetails) {
        if (androidConfig.allowSoftwareKeyAttestation) {
            return
        }
        if (details.deviceLocked != true) {
            throw AndroidKeyAttestationException.BootloaderUnlocked(details.deviceLocked)
        }
        if (details.verifiedBootState != AuthorizationList.RootOfTrust.VerifiedBootState.Verified) {
            throw AndroidKeyAttestationException.BootStateUnverified(details.verifiedBootState)
        }
    }

    private fun verifyAndroidOsVersion(details: AndroidAttestationDetails) {
        val minimalVersion = androidConfig.minimalAndroidVersion
        val deviceVersion = details.parsedAndroidVersion()
        if (deviceVersion.isLowerThan(Semver(minimalVersion, Semver.SemverType.STRICT))) {
            throw AndroidKeyAttestationException.MinimalOsVersionViolation(details.osVersion, minimalVersion)
        }
    }

    private fun verifyAndroidPatchLevel(details: AndroidAttestationDetails) {
        val freshnessInMonths = androidConfig.patchLevelFreshness
        val minimalPatchLevel = YearMonth.from(LocalDate.now().minusMonths(freshnessInMonths.toLong()))
        val devicePatchLevel =
            details.osPatchLevel?.toYearMonth()
                ?: throw AndroidKeyAttestationException.MinimalPatchLevelViolation(
                    details.osPatchLevel,
                    minimalPatchLevel.toString(),
                )
        if (devicePatchLevel.isBefore(minimalPatchLevel)) {
            throw AndroidKeyAttestationException.MinimalPatchLevelViolation(
                details.osPatchLevel,
                minimalPatchLevel.toString(),
            )
        }
    }

    private fun verifyAndroidApplication(packageInfo: AndroidPackageInfo?) {
        val expectedPackageNames = androidConfig.expectedPackageNames
        if (packageInfo?.packageName == null || packageInfo.packageName.none { it in expectedPackageNames }) {
            throw AndroidKeyAttestationException.PackageNameMismatch(packageInfo?.packageName, expectedPackageNames)
        }
        val minimalAppBuild = androidConfig.minimalAppBuild
        val appVersion = packageInfo.packageVersion
        if (appVersion == null || appVersion.all { it.toLong() < minimalAppBuild }) {
            throw AndroidKeyAttestationException.MinimalAppVersionViolation(appVersion, minimalAppBuild)
        }
        val expectedSignatureDigests =
            androidConfig.expectedSignerFingerprints.map {
                it.replace(":", "").parseHex().toBase64()
            }
        val signatureDigest = packageInfo.signatureDigest
        if (signatureDigest == null || signatureDigest.none { it in expectedSignatureDigests }) {
            throw AndroidKeyAttestationException.SignatureDigestMismatch(signatureDigest)
        }
    }

    private fun verifyAndroidVulnerableDeviceClass(details: AndroidAttestationDetails) {
        val (entry, affectedClass) = findAndroidVulnerableDeviceClass(details) ?: return
        throw AndroidKeyAttestationException.VulnerableDeviceClass(
            entry.id,
            entry.classification,
            affectedClass.fixingPatchLevel,
            details.osPatchLevel,
        )
    }

    fun findAndroidVulnerableDeviceClass(
        details: AndroidAttestationDetails,
    ): Pair<VulnerableAndroidDeviceClassEntry, AffectedAndroidDeviceClass>? =
        androidConfig.vulnerableClassEntries.firstNotNullOfOrNull { entry ->
            entry.affectedClasses
                .firstOrNull { it.affects(details) && !it.isFixedOn(details) }
                ?.let { entry to it }
        }

    private fun verifyAndroidDevicePlausibility(
        attestedDetails: AndroidAttestationDetails,
        storedDetails: AndroidAttestationDetails,
    ) {
        requireAndroidStableValue(
            "attestationIdModel",
            attestedDetails.attestationIdModel,
            storedDetails.attestationIdModel,
        )
        requireAndroidStableValue(
            "attestationIdProduct",
            attestedDetails.attestationIdProduct,
            storedDetails.attestationIdProduct,
        )
        requireAndroidStableValue(
            "attestationIdDevice",
            attestedDetails.attestationIdDevice,
            storedDetails.attestationIdDevice,
        )

        val storedVersion = storedDetails.parsedAndroidVersion()
        val deviceVersion = attestedDetails.parsedAndroidVersion()
        if (deviceVersion.isLowerThan(storedVersion)) {
            throw AndroidKeyAttestationException.VersionDecrease(
                "osVersion",
                attestedDetails.osVersion,
                storedDetails.osVersion,
            )
        }
        storedDetails.osPatchLevel?.toYearMonth()?.let { storedPatchLevel ->
            val devicePatchLevel = attestedDetails.osPatchLevel?.toYearMonth()
            if (devicePatchLevel == null || devicePatchLevel.isBefore(storedPatchLevel)) {
                throw AndroidKeyAttestationException.VersionDecrease(
                    "osPatchLevel",
                    attestedDetails.osPatchLevel,
                    storedDetails.osPatchLevel,
                )
            }
        }
        storedDetails.packageInfo?.packageVersion?.let { storedAppVersion ->
            val deviceAppVersion = attestedDetails.packageInfo?.packageVersion
            if (deviceAppVersion == null ||
                deviceAppVersion.any { newVersion -> storedAppVersion.any { oldVersion -> oldVersion > newVersion } }
            ) {
                throw AndroidKeyAttestationException.VersionDecrease(
                    "packageVersion",
                    deviceAppVersion?.toString(),
                    storedAppVersion.toString(),
                )
            }
        }
    }

    private fun requireAndroidStableValue(
        signal: String,
        deviceValue: String?,
        storedValue: String?,
    ) {
        if (storedValue != null && deviceValue != storedValue) {
            throw AndroidKeyAttestationException.DeviceMismatch(signal, deviceValue, storedValue)
        }
    }

    private fun verifyAndroidDeviceInfo(
        attestedDetails: AndroidAttestationDetails,
        deviceClass: AndroidDeviceInfo,
    ) {
        verifyDeviceClassValue(
            "attestationIdModel",
            deviceClass.model,
            attestedDetails.attestationIdModel,
        )
        verifyDeviceClassValue(
            "attestationIdProduct",
            deviceClass.product,
            attestedDetails.attestationIdProduct,
        )
        verifyDeviceClassValue(
            "attestationIdDevice",
            deviceClass.device,
            attestedDetails.attestationIdDevice,
        )
    }

    private fun verifyDeviceClassValue(
        signal: String,
        deviceClassValue: String?,
        attestedValue: String?,
    ) {
        if (attestedValue != null && deviceClassValue != attestedValue) {
            throw AndroidKeyAttestationException.DeviceClassMismatch(signal, deviceClassValue, attestedValue)
        }
    }

    private fun AndroidAttestationDetails.parsedAndroidVersion(): Semver {
        val version = this.osVersion ?: throw AndroidKeyAttestationException.MalformedVersionInformation(this)
        return try {
            Semver(version, Semver.SemverType.LOOSE)
        } catch (ex: SemverException) {
            throw AndroidKeyAttestationException.MalformedVersionInformation(this, ex)
        }
    }

    fun verifyIosDeviceProperties(
        requestedDeviceClass: IosDeviceInfo,
        storedDeviceClass: IosDeviceInfo?,
    ) {
        verifyIosAppVersion(requestedDeviceClass)
        verifyIosVersion(requestedDeviceClass)
        if (storedDeviceClass != null) {
            verifyIosDevicePlausibility(requestedDeviceClass, storedDeviceClass)
        }
        verifyIosVulnerableDeviceClass(requestedDeviceClass)
    }

    private fun verifyIosAppVersion(requestedDeviceClass: IosDeviceInfo) {
        val reportedAppVersion = requestedDeviceClass.appVersion ?: return
        val minimalAppVersion = iosConfig.parsedMinimalAppVersion
        val appVersion = reportedAppVersion.parsedAppVersionOrNull()
        if (appVersion == null || appVersion.isLowerThan(minimalAppVersion)) {
            throw IosKeyAttestationException.MinimalAppVersionViolation(
                reportedAppVersion,
                requestedDeviceClass.appBuild,
                minimalAppVersion.originalValue,
            )
        }
    }

    private fun verifyIosVersion(requestedDeviceClass: IosDeviceInfo) {
        val deviceVersion = requestedDeviceClass.parsedSystemVersion()
        if (deviceVersion.isLowerThan(iosConfig.minimalOsVersion)) {
            throw IosKeyAttestationException.MinimalVersionViolation(
                requestedDeviceClass.systemVersion,
                iosConfig.minimalOsVersion,
            )
        }
    }

    private fun verifyIosVulnerableDeviceClass(requestedDeviceClass: IosDeviceInfo) {
        val (entry, affectedClass) = findIosVulnerableDeviceClass(requestedDeviceClass) ?: return
        throw IosKeyAttestationException.VulnerableDeviceClass(
            entry.id,
            entry.classification,
            affectedClass.fixingOsVersion,
            requestedDeviceClass.systemVersion,
        )
    }

    fun findIosVulnerableDeviceClass(
        deviceClass: IosDeviceInfo,
    ): Pair<VulnerableIosDeviceClassEntry, AffectedIosDeviceClass>? {
        val deviceModel = deviceClass.hardwareModel
        val deviceVersion = deviceClass.parsedSystemVersion()
        return iosConfig.vulnerableClassEntries.firstNotNullOfOrNull { entry ->
            entry.affectedClasses
                .firstOrNull { it.affects(deviceModel) && !it.isFixedOn(deviceVersion) }
                ?.let { entry to it }
        }
    }

    private fun verifyIosDevicePlausibility(
        requestedDeviceClass: IosDeviceInfo,
        storedDeviceClass: IosDeviceInfo,
    ) {
        requireIosStableValue("model", requestedDeviceClass.model, storedDeviceClass.model)
        requireIosStableValue("hardwareModel", requestedDeviceClass.hardwareModel, storedDeviceClass.hardwareModel)
        val deviceVersion = requestedDeviceClass.parsedSystemVersion()
        val storedVersion = storedDeviceClass.parsedSystemVersion()
        if (deviceVersion.isLowerThan(storedVersion)) {
            throw IosKeyAttestationException.VersionDecrease(
                requestedDeviceClass.systemVersion,
                storedDeviceClass.systemVersion,
            )
        }
        verifyIosAppVersionPlausibility(requestedDeviceClass, storedDeviceClass)
    }

    private fun verifyIosAppVersionPlausibility(
        requestedDeviceClass: IosDeviceInfo,
        storedDeviceClass: IosDeviceInfo,
    ) {
        val storedAppVersion = storedDeviceClass.appVersion?.parsedAppVersionOrNull() ?: return
        val appVersion = requestedDeviceClass.appVersion?.parsedAppVersionOrNull()
        if (appVersion == null || appVersion.isLowerThan(storedAppVersion)) {
            throw IosKeyAttestationException.AppVersionDecrease(
                requestedDeviceClass.appVersion,
                storedDeviceClass.appVersion,
            )
        }
    }

    private fun String.parsedAppVersionOrNull(): Semver? =
        try {
            Semver(this, Semver.SemverType.LOOSE)
        } catch (_: SemverException) {
            null
        }

    private fun IosDeviceInfo.parsedSystemVersion(): Semver {
        if (systemVersion.isBlank()) {
            throw IosKeyAttestationException.MalformedVersionInformation(this)
        }
        return try {
            Semver(systemVersion, Semver.SemverType.LOOSE)
        } catch (ex: SemverException) {
            throw IosKeyAttestationException.MalformedVersionInformation(this, ex)
        }
    }

    private fun requireIosStableValue(
        signal: String,
        deviceValue: String?,
        storedValue: String?,
    ) {
        if (storedValue != null && deviceValue != storedValue) {
            throw IosKeyAttestationException.ModelMismatch(signal, deviceValue, storedValue)
        }
    }
}
