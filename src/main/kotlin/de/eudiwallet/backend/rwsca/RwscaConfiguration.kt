package de.eudiwallet.backend.rwsca

import de.eudiwallet.backend.shared.crypto.readX509Cert
import de.eudiwallet.backend.shared.hsm.HsmConfiguration
import de.eudiwallet.backend.shared.hsm.HsmKeyClass
import de.eudiwallet.backend.shared.hsm.HsmKeyRef
import de.eudiwallet.backend.shared.hsm.HsmProvider
import de.eudiwallet.backend.shared.hsm.SlotConfig
import de.eudiwallet.backend.shared.httpsignature.ResponseSignatureProfile
import de.eudiwallet.backend.shared.keyrollover.AsymmetricSigningLineage
import de.eudiwallet.backend.shared.keyrollover.CertifiedKey
import de.eudiwallet.backend.shared.keyrollover.KeyRolloverMetrics
import de.eudiwallet.backend.shared.keyrollover.KeySource
import de.eudiwallet.backend.shared.keyrollover.SymmetricKeyLineage
import de.eudiwallet.backend.shared.keyrollover.SymmetricKeySet
import de.eudiwallet.backend.shared.keyrollover.stubCertifiedKeySource
import de.eudiwallet.backend.shared.keyrollover.stubSymKeySource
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

@ConfigurationProperties(prefix = "rwsca")
class RwscaConfiguration(
    val issuer: String,
    val rwscdMasterKeyPrefix: String,
    val rwscdWteAuthKeyPrefix: String,
    val rwscdPinSymkPrefix: String,
    val rwscdAeadSymkPrefix: String,
    val rwscdWrappedKeyAeadSymkPrefix: String,
    val rwscdAccountAeadSymkPrefix: String,
    val rwscdWteRootCertPath: Resource,
    val rwscdWiAuthKeyPrefix: String,
    val rwscdWiAuthRootCertPath: Resource,
    val wiSlot: SlotConfig,
    val pinEncryptionKey: String,
    val pinRetry: PinRetryConfigurationProperties = PinRetryConfigurationProperties(),
) {
    val rwscdWteRootCert: X509Certificate = readX509Cert(rwscdWteRootCertPath).apply { checkValidity() }

    val rwscdWiAuthRootCert: X509Certificate = readX509Cert(rwscdWiAuthRootCertPath).apply { checkValidity() }

    @Suppress("MagicNumber")
    val pinSessionTokenExpireAfter: Duration = Duration.ofMinutes(1)

    @Suppress("MagicNumber")
    val wteExpireAfter: Duration = Duration.ofMinutes(1)
}

@Suppress("MagicNumber")
data class PinRetryConfigurationProperties(
    val maxTries: Int = 3,
    val backoffDurations: List<Duration> =
        listOf(
            Duration.ZERO,
            Duration.ZERO,
        ),
)

@Configuration
@Suppress("TooManyFunctions")
class RwscaKeyProvider(
    private val config: RwscaConfiguration,
    private val hsmConfiguration: HsmConfiguration,
    private val hsmProvider: HsmProvider,
    @Qualifier(RWSCA_WI_HSM_PROVIDER)
    private val rwscaWiHsmProvider: HsmProvider,
    private val s3CertChainProvider: S3CertChainProvider,
    private val ioDispatcher: CoroutineDispatcher,
    private val keyRolloverMetrics: KeyRolloverMetrics,
) {
    @Bean("rwscdMasterLineage")
    @Profile("!build-docs")
    fun rwscdMasterLineage(): SymmetricKeyLineage<HsmKeyRef.AesKeyRef> =
        SymmetricKeyLineage(
            "rwscd-master",
            listOf(config.rwscdMasterKeyPrefix),
            HsmKeyClass.AesKeyWrap,
            rwscaWiHsmProvider,
            ioDispatcher,
            keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean("rwscdWteAuthLineage")
    @Profile("!build-docs")
    fun rwscdWteAuthLineage(): AsymmetricSigningLineage =
        AsymmetricSigningLineage(
            name = "rwscd-wte-auth",
            keyPrefixes = listOf(config.rwscdWteAuthKeyPrefix),
            slotLabel = hsmConfiguration.slotLabel,
            trustAnchor = config.rwscdWteRootCert,
            hsmProvider = hsmProvider,
            s3CertChainProvider = s3CertChainProvider,
            ioDispatcher = ioDispatcher,
            keyRolloverMetrics = keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean(RWSCD_WI_AUTH_LINEAGE)
    @Profile("!build-docs")
    fun rwscdWiAuthLineage(): AsymmetricSigningLineage =
        AsymmetricSigningLineage(
            name = "rwscd-wi-auth",
            keyPrefixes = listOf(config.rwscdWiAuthKeyPrefix),
            slotLabel = hsmConfiguration.slotLabel,
            trustAnchor = config.rwscdWiAuthRootCert,
            hsmProvider = hsmProvider,
            s3CertChainProvider = s3CertChainProvider,
            ioDispatcher = ioDispatcher,
            keyRolloverMetrics = keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean("rwscdPinSymLineage")
    @Profile("!build-docs")
    fun rwscdPinSymLineage(): SymmetricKeyLineage<HsmKeyRef.GenericSecretKeyRef> =
        SymmetricKeyLineage(
            "rwscd-pin-symk",
            listOf(config.rwscdPinSymkPrefix),
            HsmKeyClass.GenericSecret,
            hsmProvider,
            ioDispatcher,
            keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean("rwscdWrappedKeyAeadSymLineage")
    @Profile("!build-docs")
    fun rwscdWrappedKeyAeadSymLineage(): SymmetricKeyLineage<HsmKeyRef.AesKeyRef> =
        SymmetricKeyLineage(
            "rwscd-wrappedkey-aead-symk",
            listOf(config.rwscdWrappedKeyAeadSymkPrefix, config.rwscdAeadSymkPrefix),
            HsmKeyClass.AesGcm,
            hsmProvider,
            ioDispatcher,
            keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean("rwscdAccountAeadSymLineage")
    @Profile("!build-docs")
    fun rwscdAccountAeadSymLineage(): SymmetricKeyLineage<HsmKeyRef.AesKeyRef> =
        SymmetricKeyLineage(
            "rwscd-account-aead-symk",
            listOf(config.rwscdAccountAeadSymkPrefix),
            HsmKeyClass.AesGcm,
            hsmProvider,
            ioDispatcher,
            keyRolloverMetrics,
        ).also { it.initialize() }

    @Bean
    fun pinEncryptionKey(): PinEncryptionKey = PinEncryptionKey(config.pinEncryptionKey)

    @Bean("rwscdMasterLineage")
    @Profile("build-docs")
    fun docsRwscdMasterKeySource(): KeySource<SymmetricKeySet> = stubSymKeySource()

    @Bean("rwscdWteAuthLineage")
    @Profile("build-docs")
    fun docsRwscdWteAuthKeySource(): KeySource<CertifiedKey> = stubCertifiedKeySource()

    @Bean("rwscdPinSymLineage")
    @Profile("build-docs")
    fun docsRwscdPinSymKeySource(): KeySource<SymmetricKeySet> = stubSymKeySource()

    @Bean("rwscdWrappedKeyAeadSymLineage")
    @Profile("build-docs")
    fun docsRwscdWrappedKeyAeadSymKeySource(): KeySource<SymmetricKeySet> = stubSymKeySource()

    @Bean("rwscdAccountAeadSymLineage")
    @Profile("build-docs")
    fun docsRwscdAccountAeadSymKeySource(): KeySource<SymmetricKeySet> = stubSymKeySource()

    @Bean(RWSCD_WI_AUTH_LINEAGE)
    @Profile("build-docs")
    fun docsRwscdWiAuthKeySource(): KeySource<CertifiedKey> = stubCertifiedKeySource()
}

const val RWSCD_WI_AUTH_LINEAGE = "rwscdWiAuthLineage"

@Component
class RwscaResponseSignature(
    @Qualifier(RWSCD_WI_AUTH_LINEAGE) override val keySource: KeySource<CertifiedKey>,
) : ResponseSignatureProfile {
    override val label = RWSCA_RESPONSE_SIGNATURE_NAME
}
