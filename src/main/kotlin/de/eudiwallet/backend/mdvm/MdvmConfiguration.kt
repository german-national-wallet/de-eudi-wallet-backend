package de.eudiwallet.backend.mdvm

import de.eudiwallet.backend.shared.crypto.readX509Cert
import de.eudiwallet.backend.shared.hsm.HsmConfiguration
import de.eudiwallet.backend.shared.hsm.HsmProvider
import de.eudiwallet.backend.shared.httpsignature.ResponseSignatureProfile
import de.eudiwallet.backend.shared.keyrollover.AsymmetricSigningLineage
import de.eudiwallet.backend.shared.keyrollover.CertifiedKey
import de.eudiwallet.backend.shared.keyrollover.KeyRolloverMetrics
import de.eudiwallet.backend.shared.keyrollover.KeySource
import de.eudiwallet.backend.shared.keyrollover.stubCertifiedKeySource
import de.eudiwallet.backend.shared.s3.S3CertChainProvider
import kotlinx.coroutines.CoroutineDispatcher
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Profile
import org.springframework.core.io.Resource
import org.springframework.stereotype.Component
import java.security.cert.X509Certificate
import java.time.Duration

@ConfigurationProperties(prefix = "mdvm")
class MdvmConfiguration(
    val issuer: String,
    val mdvmAuthPrvkPrefix: String,
    val mdvmRootCertPath: Resource,
    val mdvmWiAuthKeyPrefix: String,
    val mdvmWiAuthRootCertPath: Resource,
    @Suppress("MagicNumber")
    val tokenExpireAfter: Duration = Duration.ofMinutes(5),
    val saveAnalytics: Boolean = false,
    val traceDebugInfo: Boolean = false,
    val raspKeys: List<RaspKey> = emptyList(),
    val requireRaspVerification: Boolean = true,
    val deviceClassRevocation: DeviceClassRevocation = DeviceClassRevocation(),
    val admin: AdminAuthentication? = null,
) {
    val mdvmRootCert: X509Certificate = readX509Cert(mdvmRootCertPath).apply { checkValidity() }

    val mdvmWiAuthRootCert: X509Certificate = readX509Cert(mdvmWiAuthRootCertPath).apply { checkValidity() }

    class DeviceClassRevocation(
        @Suppress("MagicNumber")
        val staleAfter: Duration = Duration.ofMinutes(5),
        val pageSize: Int = 1000,
    )

    class AdminAuthentication(
        val issuer: String,
        val jwksUri: String,
        val audience: String,
        val group: String,
    )

    class RaspKey(
        val id: String,
        val secret: String,
    )
}

@Configuration
class MdvmTokenKeyProvider(
    private val config: MdvmConfiguration,
    private val hsmConfiguration: HsmConfiguration,
    private val hsmProvider: HsmProvider,
    private val s3CertChainProvider: S3CertChainProvider,
    private val ioDispatcher: CoroutineDispatcher,
    private val keyRolloverMetrics: KeyRolloverMetrics,
) {
    @Bean("mdvmAttestationLineage")
    @Profile("!build-docs")
    fun mdvmAttestationLineage(): AsymmetricSigningLineage =
        AsymmetricSigningLineage(
            name = "mdvm-attestation",
            keyPrefixes = listOf(config.mdvmAuthPrvkPrefix),
            slotLabel = hsmConfiguration.slotLabel,
            trustAnchor = config.mdvmRootCert,
            hsmProvider = hsmProvider,
            s3CertChainProvider = s3CertChainProvider,
            ioDispatcher = ioDispatcher,
            keyRolloverMetrics = keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean("mdvmAttestationLineage")
    @Profile("build-docs")
    fun docsMdvmAttestationKeySource(): KeySource<CertifiedKey> = stubCertifiedKeySource()

    @Bean(name = [MDVM_WI_AUTH_LINEAGE])
    @Profile("!build-docs")
    fun mdvmWiAuthLineage(): AsymmetricSigningLineage =
        AsymmetricSigningLineage(
            name = "mdvm-wi-auth",
            keyPrefixes = listOf(config.mdvmWiAuthKeyPrefix),
            slotLabel = hsmConfiguration.slotLabel,
            trustAnchor = config.mdvmWiAuthRootCert,
            hsmProvider = hsmProvider,
            s3CertChainProvider = s3CertChainProvider,
            ioDispatcher = ioDispatcher,
            keyRolloverMetrics = keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean(name = [MDVM_WI_AUTH_LINEAGE])
    @Profile("build-docs")
    fun docsMdvmWiAuthKeySource(): KeySource<CertifiedKey> = stubCertifiedKeySource()
}

const val MDVM_WI_AUTH_LINEAGE = "mdvmWiAuthLineage"

@Component
class MdvmResponseSignature(
    @Qualifier(MDVM_WI_AUTH_LINEAGE) override val keySource: KeySource<CertifiedKey>,
) : ResponseSignatureProfile {
    override val label = MDVM_RESPONSE_SIGNATURE_NAME
}
