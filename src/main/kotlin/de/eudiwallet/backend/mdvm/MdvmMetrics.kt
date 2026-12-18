package de.eudiwallet.backend.mdvm

import de.eudiwallet.backend.shared.telemetry.walletCounterBuilder
import io.opentelemetry.api.common.Attributes
import io.opentelemetry.api.metrics.Meter
import org.springframework.stereotype.Component

private val IOS_MODEL_PATTERN = Regex("""(iPhone|iPad|iPod)(\d{1,2},\d{1,2})?""")

private val ANDROID_DEVICE_ID_PATTERN = Regex("""[A-Za-z0-9 ._-]{1,32}""")

private val VERSION_PATTERN = Regex("""\d{1,3}(\.\d{1,4}){0,2}""")

private val OS_PATCH_LEVEL_PATTERN = Regex("""\d{4}\.\d{2}""")

private val APP_VERSION_PATTERN = Regex("""\d{1,10}""")

private const val DEVICE_TYPE_ATTRIBUTE = "mdvm.deviceType"

private const val OTHER_DIMENSION_VALUE = "other"
private const val UNKNOWN_DIMENSION_VALUE = "unknown"

private const val ABSENT_RASP_KEY_ID = "absent"

sealed interface DeviceMetricDimensions {
    fun toAttributes(): Attributes

    data class Ios(
        val model: String,
        val systemVersion: String,
        val appVersion: String?,
    ) : DeviceMetricDimensions {
        override fun toAttributes(): Attributes =
            Attributes.builder()
                .put(DEVICE_TYPE_ATTRIBUTE, "IOS")
                .put("mdvm.model", model.normalizedTo(IOS_MODEL_PATTERN))
                .put("mdvm.systemVersion", systemVersion.normalizedTo(VERSION_PATTERN))
                .put("mdvm.appVersion", appVersion.normalizedTo(VERSION_PATTERN))
                .build()
    }

    data class Android(
        val attestationIdModel: String?,
        val attestationIdProduct: String?,
        val attestationIdDevice: String?,
        val osVersion: String?,
        val osPatchLevel: String?,
        val appVersion: String?,
    ) : DeviceMetricDimensions {
        override fun toAttributes(): Attributes =
            Attributes.builder()
                .put(DEVICE_TYPE_ATTRIBUTE, "ANDROID")
                .put("mdvm.attestationIdModel", attestationIdModel.normalizedTo(ANDROID_DEVICE_ID_PATTERN))
                .put("mdvm.attestationIdProduct", attestationIdProduct.normalizedTo(ANDROID_DEVICE_ID_PATTERN))
                .put("mdvm.attestationIdDevice", attestationIdDevice.normalizedTo(ANDROID_DEVICE_ID_PATTERN))
                .put("mdvm.osVersion", osVersion.normalizedTo(VERSION_PATTERN))
                .put("mdvm.osPatchLevel", osPatchLevel.normalizedTo(OS_PATCH_LEVEL_PATTERN))
                .put("mdvm.appVersion", appVersion.normalizedTo(APP_VERSION_PATTERN))
                .build()
    }

    fun String?.normalizedTo(pattern: Regex): String =
        when {
            this == null -> UNKNOWN_DIMENSION_VALUE
            pattern.matches(this) -> this
            else -> OTHER_DIMENSION_VALUE
        }
}

@Component
class MdvmMetrics(
    meter: Meter,
    config: MdvmConfiguration,
) {
    private val raspKeyIds = config.raspKeys.map { it.id }.toSet()

    private val deviceRegisteredCounter by lazy {
        meter.walletCounterBuilder("mdvm_device_registered", "Devices registered, by normalized device properties")
            .build()
    }

    private val deviceRenewedCounter by lazy {
        meter.walletCounterBuilder("mdvm_device_renewed", "MDVM token renewals, by normalized device properties")
            .build()
    }

    private val deviceRejectedCounter =
        meter.walletCounterBuilder(
            "mdvm_device_rejected",
            "Registrations and renewals rejected, by internal error code and device type",
        ).build()

    private val integrityChecksSkipRequestedCounter =
        meter.walletCounterBuilder(
            "mdvm_integrity_checks_skip_requested",
            "Registrations and renewals asking to skip integrity checks, allowed or not, by device type",
        ).build()

    private val raspKeyUsedCounter =
        meter.walletCounterBuilder(
            "mdvm_rasp_key_used",
            "Registrations and renewals by the RASP key used for verification",
        ).build()

    init {
        DeviceType.entries.forEach { deviceType ->
            InternalErrorCode.entries.forEach { deviceRejectedCounter.add(0, rejectedAttributes(it, deviceType)) }
            integrityChecksSkipRequestedCounter.add(0, deviceTypeAttributes(deviceType).build())
            (raspKeyIds + ABSENT_RASP_KEY_ID + OTHER_DIMENSION_VALUE).forEach {
                raspKeyUsedCounter.add(0, raspKeyAttributes(it, deviceType))
            }
        }
    }

    fun countDeviceRegistered(dimensions: DeviceMetricDimensions) =
        deviceRegisteredCounter.add(1, dimensions.toAttributes())

    fun countDeviceRenewed(dimensions: DeviceMetricDimensions) = deviceRenewedCounter.add(1, dimensions.toAttributes())

    fun countDeviceRejected(
        code: InternalErrorCode,
        deviceType: DeviceType,
    ) = deviceRejectedCounter.add(1, rejectedAttributes(code, deviceType))

    private fun rejectedAttributes(
        code: InternalErrorCode,
        deviceType: DeviceType,
    ) = deviceTypeAttributes(deviceType).put("mdvm.internalErrorCode", code.name).build()

    fun countIntegrityChecksSkipRequested(deviceType: DeviceType) =
        integrityChecksSkipRequestedCounter.add(1, deviceTypeAttributes(deviceType).build())

    fun countRaspKeyUsed(
        keyId: String?,
        deviceType: DeviceType,
    ) = raspKeyUsedCounter.add(
        1,
        raspKeyAttributes(
            when (keyId) {
                null -> ABSENT_RASP_KEY_ID
                in raspKeyIds -> keyId
                else -> OTHER_DIMENSION_VALUE
            },
            deviceType,
        ),
    )

    private fun raspKeyAttributes(
        keyId: String,
        deviceType: DeviceType,
    ) = deviceTypeAttributes(deviceType).put("mdvm.raspKeyId", keyId).build()

    private fun deviceTypeAttributes(deviceType: DeviceType) =
        Attributes.builder().put(DEVICE_TYPE_ATTRIBUTE, deviceType.name)
}
