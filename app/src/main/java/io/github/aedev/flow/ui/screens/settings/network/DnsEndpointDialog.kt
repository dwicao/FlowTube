package io.github.aedev.flow.ui.screens.settings.network

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import io.github.aedev.flow.R
import io.github.aedev.flow.network.DnsConfig
import io.github.aedev.flow.ui.components.shared.FlowChoice
import io.github.aedev.flow.ui.components.shared.FlowChoiceDialog

/** The DNS-over-HTTPS provider encrypted lookups go to. */
@Composable
internal fun DnsEndpointDialog(
    selected: String,
    onSelect: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    FlowChoiceDialog(
        title = stringResource(R.string.dns_settings_endpoint),
        description = stringResource(R.string.dns_settings_endpoint_desc),
        options = DnsConfig.DOH_PRESETS.map { FlowChoice(it.url, stringResource(it.label)) },
        selected = selected,
        onSelect = onSelect,
        onDismiss = onDismiss,
    )
}
