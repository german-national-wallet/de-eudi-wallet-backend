package de.eudiwallet.backend.wpb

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

@ConfigurationProperties(prefix = "wpb")
class WpbConfiguration(
    val issuer: String,
    val clientId: String = "cbc61b45-907a-4c65-8467-3194d8af12ab",
    val walletName: String = "UNKNOWN",
    val walletVersion: String = "UNKNOWN",
    val walletSolutionCertificationInformation: String = "UNKNOWN",
    val walletLink: String = "UNKNOWN",
    val wpbWiaAuthKeyPrefix: String,
    val wpbWiaRootCertPath: Resource,
    val wpbWiAuthKeyPrefix: String,
    val wpbWiAuthRootCertPath: Resource,
) {
    val wpbWiaRootCert: X509Certificate = readX509Cert(wpbWiaRootCertPath).apply { checkValidity() }

    val wpbWiAuthRootCert: X509Certificate = readX509Cert(wpbWiAuthRootCertPath).apply { checkValidity() }

    @Suppress("MagicNumber")
    val wiaExpireAfter: Duration = Duration.ofMinutes(15)
}

@Configuration
class WpbKeyProvider(
    private val config: WpbConfiguration,
    private val hsmConfiguration: HsmConfiguration,
    private val hsmProvider: HsmProvider,
    private val s3CertChainProvider: S3CertChainProvider,
    private val ioDispatcher: CoroutineDispatcher,
    private val keyRolloverMetrics: KeyRolloverMetrics,
) {
    @Bean(name = ["wpbWiaAuthLineage"])
    @Profile("!build-docs")
    fun wpbWiaAuthLineage(): AsymmetricSigningLineage =
        AsymmetricSigningLineage(
            name = "wpb-wia-auth",
            keyPrefixes = listOf(config.wpbWiaAuthKeyPrefix),
            slotLabel = hsmConfiguration.slotLabel,
            trustAnchor = config.wpbWiaRootCert,
            hsmProvider = hsmProvider,
            s3CertChainProvider = s3CertChainProvider,
            ioDispatcher = ioDispatcher,
            keyRolloverMetrics = keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean(name = ["wpbWiaAuthLineage"])
    @Profile("build-docs")
    fun docsWpbWiaAuthKeySource(): KeySource<CertifiedKey> = stubCertifiedKeySource()

    @Bean(name = [WPB_WI_AUTH_LINEAGE])
    @Profile("!build-docs")
    fun wpbWiAuthLineage(): AsymmetricSigningLineage =
        AsymmetricSigningLineage(
            name = "wpb-wi-auth",
            keyPrefixes = listOf(config.wpbWiAuthKeyPrefix),
            slotLabel = hsmConfiguration.slotLabel,
            trustAnchor = config.wpbWiAuthRootCert,
            hsmProvider = hsmProvider,
            s3CertChainProvider = s3CertChainProvider,
            ioDispatcher = ioDispatcher,
            keyRolloverMetrics = keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean(name = [WPB_WI_AUTH_LINEAGE])
    @Profile("build-docs")
    fun docsWpbWiAuthKeySource(): KeySource<CertifiedKey> = stubCertifiedKeySource()
}

const val WPB_WI_AUTH_LINEAGE = "wpbWiAuthLineage"

@Component
class WpbResponseSignature(
    @Qualifier(WPB_WI_AUTH_LINEAGE) override val keySource: KeySource<CertifiedKey>,
) : ResponseSignatureProfile {
    override val label = WPB_RESPONSE_SIGNATURE_NAME
}
