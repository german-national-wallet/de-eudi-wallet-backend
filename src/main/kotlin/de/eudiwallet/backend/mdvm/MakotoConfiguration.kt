package de.eudiwallet.backend.mdvm

import at.asitplus.attestation.IosAttestationConfiguration
import at.asitplus.attestation.Makoto
import at.asitplus.attestation.android.AndroidAttestationConfiguration
import at.asitplus.attestation.android.AndroidRevocationList
import at.asitplus.attestation.android.GOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS
import at.asitplus.attestation.android.PatchLevel
import at.asitplus.attestation.android.TrustedRoot
import at.asitplus.attestation.android.parseHex
import com.vdurmont.semver4j.Semver
import de.eudiwallet.backend.shared.crypto.readX509Cert
import io.github.oshai.kotlinlogging.KotlinLogging
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.core.io.Resource
import java.time.YearMonth
import kotlin.time.Clock
import kotlin.time.Duration.Companion.hours

@Configuration
class MakotoConfiguration(
    private val iosConfig: IOSIntegrityConfig,
    private val androidConfig: AndroidIntegrityConfig,
    private val androidLeakedKeyLoader: AndroidLeakedKeyLoader,
) {
    @Bean
    fun makoto() =
        Makoto(
            androidAttestationConfiguration =
                AndroidAttestationConfiguration(
                    enableSoftwareAttestation = androidConfig.allowSoftwareKeyAttestation,
                    applications =
                        androidConfig.expectedPackageNames.map { packageName ->
                            AndroidAttestationConfiguration.AppData(
                                packageName = packageName,
                                signerFingerprints =
                                    androidConfig.expectedSignerFingerprints.map {
                                        it.replace(":", "").parseHex()
                                    }.toSet(),
                            )
                        },
                    attestationStatementValiditySeconds = 1.hours.inWholeSeconds,
                    hardwareTrustedRoots =
                        GOOGLE_DEFAULT_HARDWARE_TRUST_ANCHORS + androidConfig.additionalTrustedRoot.loadTrustedRoot(),
                    androidVersion = androidConfig.minimalAndroidVersion.androidVersionAsNumber(),
                    patchLevel = androidConfig.patchLevelFreshness.asPatchLevel(),
                    allowBootloaderUnlock = false,
                    revocation =
                        listOf(
                            AndroidRevocationList.GoogleDefaultLoaderConfig,
                            AndroidLeakedKeyLoader.Configuration(androidLeakedKeyLoader),
                        ),
                ),
            iosAttestationConfiguration =
                IosAttestationConfiguration(
                    applications =
                        buildList {
                            addAll(iosConfig.acceptableApps.asAppData(isProduction = true))
                            if (iosConfig.allowAppAttestDevEnvironment) {
                                addAll(iosConfig.acceptableApps.asAppData(isProduction = false))
                            }
                        },
                    attestationStatementValiditySeconds = 1.hours.inWholeSeconds,
                    iosVersion =
                        IosAttestationConfiguration.OsVersions(
                            iosConfig.minimalOsVersion,
                            iosConfig.minimalBuildNumber,
                        ),
                ),
            clock = Clock.System,
        )

    private fun List<IosApp>.asAppData(isProduction: Boolean) =
        flatMap { app ->
            buildList {
                if (iosConfig.additionalTrustedRootPair.isNotEmpty()) {
                    add(
                        IosAttestationConfiguration.AppData(
                            teamIdentifier = app.teamIdentifier,
                            bundleIdentifier = app.bundleIdentifier,
                            sandbox = !isProduction,
                            trustedRootOverrides = iosConfig.additionalTrustedRootPair,
                        ),
                    )
                }
                add(
                    IosAttestationConfiguration.AppData(
                        teamIdentifier = app.teamIdentifier,
                        bundleIdentifier = app.bundleIdentifier,
                        sandbox = !isProduction,
                    ),
                )
            }
        }

    @Suppress("MagicNumber")
    private fun String.androidVersionAsNumber(): Int {
        val version = Semver(this, Semver.SemverType.STRICT)
        return version.major.toInt() * 10000 + version.minor.toInt() * 100 + version.patch.toInt()
    }

    private fun Int.asPatchLevel() = PatchLevel(YearMonth.now().minusMonths(this.toLong()))

    private fun Resource?.loadTrustedRoot(): Set<TrustedRoot> =
        if (this != null) {
            val certificate = readX509Cert(this)
            log.warn {
                "Trusting an additional Android key attestation root from $description: " +
                    "${certificate.subjectX500Principal.name}. Production trusts one for the window of a load test only."
            }
            setOf(TrustedRoot.Certificate(certificate))
        } else {
            emptySet()
        }

    private val log = KotlinLogging.logger {}
}
