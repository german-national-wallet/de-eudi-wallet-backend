package de.eudiwallet.backend.shared.mdvmtoken

import de.eudiwallet.backend.shared.telemetry.TelemetryService
import java.util.UUID

const val MDVM_WI_ID_ATTR = "mdvm_wi_id"

fun TelemetryService.traceMdvmWiId(mdvmAccountId: MdvmAccountId) = traceMdvmWiId(mdvmAccountId.toString())

fun TelemetryService.traceMdvmWiId(mdvmWiId: UUID) = traceMdvmWiId(mdvmWiId.toString())

fun TelemetryService.traceMdvmWiId(mdvmWiId: String) = traceAttributes(mapOf(MDVM_WI_ID_ATTR to mdvmWiId))
