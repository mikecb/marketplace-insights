"""Config flow for Marketplace Insights."""

from typing import Any

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult

from .const import DOMAIN


class MarketplaceInsightsConfigFlow(ConfigFlow, domain=DOMAIN):
    """Set up Marketplace Insights, there is nothing to configure."""

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> ConfigFlowResult:
        """Confirm the set up."""
        if user_input is None:
            return self.async_show_form(step_id="user")
        return self.async_create_entry(title="Marketplace Insights", data={})
