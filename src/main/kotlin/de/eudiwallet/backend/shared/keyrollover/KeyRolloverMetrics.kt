package de.eudiwallet.backend.shared.keyrollover

import de.eudiwallet.backend.shared.crypto.commonName
import de.eudiwallet.backend.shared.hsm.HsmKey
import de.eudiwallet.backend.shared.hsm.HsmKeyId
import de.eudiwallet.backend.shared.telemetry.walletGaugeBuilder
import io.opentelemetry.api.common.AttributeKey.stringKey
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.metrics.Meter
import org.springframework.stereotype.Component
import java.security.cert.X509Certificate
import java.time.LocalDate
import java.time.temporal.ChronoUnit
import java.util.concurrent.ConcurrentHashMap

@Component
class KeyRolloverMetrics(
    meter: Meter,
) {
    private data class DatedKey(
        val keyId: HsmKeyId,
        val keyLabel: String,
        val date: LocalDate,
    )

    private val primaryKeyExpiryByLineage = ConcurrentHashMap<String, DatedKey>()
    private val nextKeyStartByLineage = ConcurrentHashMap<String, DatedKey>()
    private val certificatesByLineage = ConcurrentHashMap<String, List<X509Certificate>>()

    init {
        meter.daysUntilGauge(
            "primary_key_time_to_expiry",
            "Days until the primary key of a lineage expires",
            primaryKeyExpiryByLineage,
        )
        meter.daysUntilGauge(
            "next_key_time_to_primary",
            "Days until the next key of a lineage is scheduled to become primary",
            nextKeyStartByLineage,
        )
        meter.walletGaugeBuilder(
            "certificate_time_to_expiry",
            "Days until each certificate of a lineage's held chain, its pinned root included, expires",
        ).ofLongs()
            .setUnit("d")
            .buildWithCallback { measurement ->
                certificatesByLineage.forEach { (lineage, path) ->
                    path.forEachIndexed { index, certificate ->
                        measurement.record(
                            ChronoUnit.DAYS.between(LocalDate.now(), certificate.notAfter.toInstant().lastUsableDay()),
                            Attributes
                                .builder()
                                .put("lineage", lineage)
                                .put("position", position(index, path.lastIndex))
                                .put("subject", certificate.subjectX500Principal.commonName())
                                .put("serial", certificate.serialNumber.toString(HEX))
                                .build(),
                        )
                    }
                }
            }
    }

    fun setPrimaryKeyExpiryDate(
        lineage: String,
        key: HsmKey,
        expiryDate: LocalDate,
    ) {
        primaryKeyExpiryByLineage[lineage] = DatedKey(key.keyId, key.label, expiryDate)
    }

    fun setCertificates(
        lineage: String,
        path: List<X509Certificate>,
    ) {
        certificatesByLineage[lineage] = path
    }

    fun setNextKey(
        lineage: String,
        nextKey: HsmKey?,
    ) {
        if (nextKey != null) {
            nextKeyStartByLineage[lineage] = DatedKey(nextKey.keyId, nextKey.label, nextKey.startDate)
        } else {
            nextKeyStartByLineage.remove(lineage)
        }
    }

    private fun Meter.daysUntilGauge(
        name: String,
        description: String,
        keyByLineage: Map<String, DatedKey>,
    ) = walletGaugeBuilder(name, description)
        .ofLongs()
        .setUnit("d")
        .buildWithCallback { measurement ->
            keyByLineage.forEach { (lineage, key) ->
                measurement.record(
                    ChronoUnit.DAYS.between(LocalDate.now(), key.date),
                    Attributes.of(
                        stringKey("lineage"),
                        lineage,
                        stringKey("key_id"),
                        key.keyId.value,
                        stringKey("key_label"),
                        key.keyLabel,
                    ),
                )
            }
        }
}

private const val HEX = 16

private fun position(
    index: Int,
    lastIndex: Int,
) = when (index) {
    0 -> "leaf"
    lastIndex -> "root"
    else -> "intermediate"
}
