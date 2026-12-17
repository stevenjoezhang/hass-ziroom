"""Entity definition for climate devices."""

from __future__ import annotations

from typing import Any

from homeassistant.components.climate import (
    ATTR_TEMPERATURE,
    FAN_AUTO,
    FAN_HIGH,
    FAN_LOW,
    FAN_MEDIUM,
    SWING_OFF,
    SWING_ON,
    ClimateEntity,
    ClimateEntityFeature,
    HVACMode,
)
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import UnitOfTemperature
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.entity_platform import AddEntitiesCallback

from .api import ZiroomDevice
from .capabilities import Capability, Element, ReadOnly, assign, device_kind, parse_number
from .coordinator import ZiroomCoordinator
from .entity import ZiroomEntity, async_setup_entities

_HVAC_KEYWORDS: tuple[tuple[str, HVACMode], ...] = (
    ("自动", HVACMode.AUTO),
    ("除湿", HVACMode.DRY),
    ("送风", HVACMode.FAN_ONLY),
    ("通风", HVACMode.FAN_ONLY),
    ("制冷", HVACMode.COOL),
    ("制热", HVACMode.HEAT),
)
_HVAC_BY_VALUE = {
    "0": HVACMode.HEAT,
    "1": HVACMode.COOL,
    "2": HVACMode.AUTO,
    "3": HVACMode.DRY,
    "4": HVACMode.FAN_ONLY,
}
_HVAC_ORDER = (HVACMode.HEAT, HVACMode.COOL, HVACMode.AUTO, HVACMode.DRY, HVACMode.FAN_ONLY)

_FAN_KEYWORDS: tuple[tuple[str, str], ...] = (
    ("自动", FAN_AUTO),
    ("静音", FAN_LOW),
    ("大", FAN_HIGH),
    ("强", FAN_HIGH),
    ("高", FAN_HIGH),
    ("中", FAN_MEDIUM),
    ("小", FAN_LOW),
    ("低", FAN_LOW),
    ("弱", FAN_LOW),
)
_FAN_BY_VALUE = {
    "40": FAN_LOW,
    "60": FAN_MEDIUM,
    "80": FAN_HIGH,
    "102": FAN_AUTO,
}
_FAN_ORDER = (FAN_LOW, FAN_MEDIUM, FAN_HIGH, FAN_AUTO)


def _map_option(
    element: Element,
    keywords: tuple[tuple[str, str], ...],
    by_value: dict[str, str],
) -> str | None:
    for keyword, target in keywords:
        if keyword in element.name:
            return target
    return by_value.get(str(element.value))


class ZiroomClimate(ZiroomEntity, ClimateEntity):
    """A Ziroom air conditioner."""

    _attr_temperature_unit = UnitOfTemperature.CELSIUS
    _attr_target_temperature_step = 1.0

    def __init__(
        self,
        coordinator: ZiroomCoordinator,
        entry: ConfigEntry,
        device: ZiroomDevice,
        roles: dict[str, Capability],
        read_only: list[ReadOnly],
    ) -> None:
        super().__init__(coordinator, entry, device.dev_uuid, name=device.name)
        self._power: Capability = roles["power"]
        self._mode: Capability = roles["mode"]
        self._temp = roles.get("temperature")
        self._fan = roles.get("fan")
        self._swing = roles.get("swing")
        self._indoor = next(
            (r.state_code for r in read_only if r.group_code == "show_inside_tem"), None
        )

        self._hvac_elements: dict[HVACMode, Element] = {}
        self._hvac_by_value: dict[str, HVACMode] = {}
        for el in self._mode.elements:
            mode = _map_option(el, _HVAC_KEYWORDS, _HVAC_BY_VALUE)
            if mode is not None and mode not in self._hvac_elements:
                self._hvac_elements[mode] = el
                self._hvac_by_value[str(el.value)] = mode
        self._attr_hvac_modes = [HVACMode.OFF] + [
            m for m in _HVAC_ORDER if m in self._hvac_elements
        ]

        features = ClimateEntityFeature.TURN_ON | ClimateEntityFeature.TURN_OFF
        if self._temp is not None:
            features |= ClimateEntityFeature.TARGET_TEMPERATURE
            self._attr_min_temp = self._temp.min if self._temp.min is not None else 16.0
            self._attr_max_temp = self._temp.max if self._temp.max is not None else 31.0
        if self._fan is not None:
            self._fan_elements: dict[str, Element] = {}
            self._fan_by_value: dict[str, str] = {}
            for el in self._fan.elements:
                fan = _map_option(el, _FAN_KEYWORDS, _FAN_BY_VALUE)
                if fan is not None and fan not in self._fan_elements:
                    self._fan_elements[fan] = el
                    self._fan_by_value[str(el.value)] = fan
            if self._fan_elements:
                features |= ClimateEntityFeature.FAN_MODE
                self._attr_fan_modes = [f for f in _FAN_ORDER if f in self._fan_elements]
        if self._swing is not None:
            features |= ClimateEntityFeature.SWING_MODE
            self._attr_swing_modes = [SWING_OFF, SWING_ON]
        self._attr_supported_features = features

    @property
    def hvac_mode(self) -> HVACMode | None:
        power = self._state(self._power.state_code)
        if power is None:
            return None
        if power == str(self._power.off.value):
            return HVACMode.OFF
        return self._hvac_by_value.get(self._state(self._mode.state_code) or "")

    @property
    def target_temperature(self) -> float | None:
        if self._temp is None:
            return None
        return parse_number(self._state(self._temp.state_code))

    @property
    def current_temperature(self) -> float | None:
        return parse_number(self._state(self._indoor))

    @property
    def fan_mode(self) -> str | None:
        if self._fan is None or not getattr(self, "_fan_by_value", None):
            return None
        return self._fan_by_value.get(self._state(self._fan.state_code) or "")

    @property
    def swing_mode(self) -> str | None:
        if self._swing is None:
            return None
        value = self._state(self._swing.state_code)
        if value is None:
            return None
        return SWING_ON if value == str(self._swing.on.value) else SWING_OFF

    async def async_set_hvac_mode(self, hvac_mode: HVACMode) -> None:
        if hvac_mode == HVACMode.OFF:
            await self._async_send(self._power.off)
            return
        element = self._hvac_elements.get(hvac_mode)
        if element is None:
            raise HomeAssistantError(f"这台空调不支持模式 {hvac_mode}")
        if self._state(self._power.state_code) != str(self._power.on.value):
            await self._async_send(self._power.on)
        if self._state(self._mode.state_code) != str(element.value):
            await self._async_send(element, element.value)

    async def async_set_temperature(self, **kwargs: Any) -> None:
        temperature = kwargs.get(ATTR_TEMPERATURE)
        if temperature is None or self._temp is None:
            return
        value = max(self.min_temp, min(self.max_temp, float(temperature)))
        await self._async_send(self._temp.elements[0], value)

    async def async_set_fan_mode(self, fan_mode: str) -> None:
        element = getattr(self, "_fan_elements", {}).get(fan_mode)
        if element is None:
            raise HomeAssistantError(f"这台空调不支持风速 {fan_mode}")
        await self._async_send(element, element.value)

    async def async_set_swing_mode(self, swing_mode: str) -> None:
        if self._swing is None:
            return
        element = self._swing.on if swing_mode == SWING_ON else self._swing.off
        await self._async_send(element, element.value)


async def async_setup_entry(
    hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback
) -> None:
    def factory(
        coordinator: ZiroomCoordinator, entry: ConfigEntry, device: ZiroomDevice
    ) -> list[ZiroomEntity]:
        caps, read_only = coordinator.capabilities_for(device.dev_uuid)
        roles = assign(device_kind(device.model_code, device.prod_type_name), caps)["climate"]
        if not roles:
            return []
        return [ZiroomClimate(coordinator, entry, device, roles, read_only)]

    async_setup_entities(hass, entry, async_add_entities, factory)
