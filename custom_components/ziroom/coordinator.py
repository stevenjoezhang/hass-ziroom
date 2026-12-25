"""Data update coordinator for ziroom integration."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from datetime import timedelta
from typing import Any

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .api import (
    ZiroomApi,
    ZiroomAuthError,
    ZiroomDevice,
    ZiroomError,
    _normalize_groups,
)
from .capabilities import Capability, Element, ReadOnly, parse
from .const import (
    CONF_ALLOW_CONTROL,
    CONF_HID,
    CONF_MQTT_ENABLED,
    CONF_SCAN_INTERVAL,
    DEFAULT_ALLOW_CONTROL,
    DEFAULT_MQTT_ENABLED,
    DEFAULT_SCAN_INTERVAL,
    DOMAIN,
    MIN_COMMAND_INTERVAL,
)
from .control import ZiroomMqtt, format_value

_LOGGER = logging.getLogger(__name__)


def _as_bool(value: Any) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "online")
    return bool(value)


class ZiroomCoordinator(DataUpdateCoordinator[dict[str, Any]]):
    """Poll the cloud, keep device states and dispatch control commands."""

    def __init__(self, hass: HomeAssistant, api: ZiroomApi, entry: ConfigEntry) -> None:
        options = entry.options or {}
        hid = options.get(CONF_HID) or entry.data[CONF_HID]
        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}-{hid}",
            update_interval=timedelta(
                seconds=options.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL)
            ),
        )
        self.api = api
        self.entry = entry
        self.hid = hid
        self.allow_control = options.get(CONF_ALLOW_CONTROL, DEFAULT_ALLOW_CONTROL)
        self.mqtt_enabled = options.get(CONF_MQTT_ENABLED, DEFAULT_MQTT_ENABLED)
        self.control_maps: dict[str, dict[str, Any]] = {}
        self._caps_cache: dict[str, tuple[list[Capability], list[ReadOnly]]] = {}
        self._mqtt: ZiroomMqtt | None = None
        self._mqtt_token: str | None = None
        self._locks: dict[str, asyncio.Lock] = {}
        self._last_command: dict[str, float] = {}

    async def _async_update_data(self) -> dict[str, Any]:
        # The API retries only the expired request, never the entire refresh.
        try:
            await self.api.async_ensure_token()
            return await self._async_fetch()
        except ZiroomAuthError as err:
            raise ConfigEntryAuthFailed(str(err)) from err
        except ZiroomError as err:
            raise UpdateFailed(f"拉取失败：{err}") from err

    async def _async_fetch(self) -> dict[str, Any]:
        homes = await self.api.async_get_homes()
        if homes and not any(h["hid"] == self.hid for h in homes):
            _LOGGER.warning("hid %s 不在家庭列表里，改用 %s", self.hid, homes[0]["hid"])
            self.hid = homes[0]["hid"]
        devices = await self.api.async_get_devices(self.hid)

        missing = [d for d in devices if d.dev_uuid not in self.control_maps]
        if missing:
            try:
                fresh = await self.api.async_get_control_maps(self.hid, missing)
            except ZiroomError as err:
                _LOGGER.warning("拉取控制功能码失败：%s", err)
                fresh = {}
            self.control_maps.update(fresh)

        for device in devices:
            entry_groups = device.raw.get("groupInfoMap") or {}
            merged = self.control_maps.get(device.dev_uuid)
            if entry_groups and merged is not None:
                for code, group in _normalize_groups(entry_groups).items():
                    merged.setdefault(code, group)
        self._caps_cache.clear()

        await self._async_maybe_start_mqtt()
        return {"hid": self.hid, "homes": homes, "devices": devices}

    def capabilities_for(self, dev_uuid: str) -> tuple[list[Capability], list[ReadOnly]]:
        if dev_uuid not in self._caps_cache:
            self._caps_cache[dev_uuid] = parse(self.control_maps.get(dev_uuid))
        return self._caps_cache[dev_uuid]

    def device_by_uuid(self, dev_uuid: str) -> ZiroomDevice | None:
        for device in (self.data or {}).get("devices", []):
            if device.dev_uuid == dev_uuid:
                return device
        return None

    async def async_control(self, dev_uuid: str, element: Element, value: Any = None) -> None:
        """Send one control command and update the local state optimistically."""
        if not self.allow_control:
            raise HomeAssistantError("控制已在集成选项里关闭（allow_control=false）")
        device = self.device_by_uuid(dev_uuid)
        if device is None:
            raise HomeAssistantError(f"设备 {dev_uuid} 不在当前家庭里")
        param = None if value is None else format_value(value)

        lock = self._locks.setdefault(dev_uuid, asyncio.Lock())
        async with lock:
            wait = self._last_command.get(dev_uuid, 0.0) + MIN_COMMAND_INTERVAL - time.monotonic()
            if wait > 0:
                await asyncio.sleep(wait)
            try:
                await self.api.async_control_device(
                    self.hid,
                    dev_uuid,
                    device.prod_type_id,
                    element.oper_code,
                    param,
                    allow_control=True,
                )
            except ZiroomError as err:
                raise HomeAssistantError(f"控制失败：{err}") from err
            finally:
                self._last_command[dev_uuid] = time.monotonic()

        device.dev_state_map[element.state_code] = (
            str(element.value) if value is None else format_value(value)
        )
        self.async_update_listeners()

    async def _async_maybe_start_mqtt(self) -> None:
        if not self.mqtt_enabled:
            await self.async_stop_mqtt()
            return
        if self._mqtt is not None and self._mqtt_token == self.api.token:
            return
        await self.async_stop_mqtt()
        try:
            info = await self.api.async_get_mqtt_info(self.hid)
        except ZiroomError as err:
            _LOGGER.warning("获取 MQTT 参数失败（下一次轮询重试）：%s", err)
            return
        host = info.get("nodeIp")
        if not host:
            _LOGGER.warning("getMqttMsg 没返回 nodeIp：%s", info)
            return
        port = int(info.get("nodePort") or 8883)
        topic = info.get("toAppTopic") or f"/smart/{self.hid}"
        token = self.api.token

        def _create_and_connect() -> ZiroomMqtt:
            client = ZiroomMqtt(
                host,
                port,
                self.api.imei,
                self.api.uid,
                token,
                on_message=self._on_mqtt_message,
                on_connect=self._on_mqtt_connect,
                on_disconnect=self._on_mqtt_disconnect,
                uplink_topic=info.get("toServerTopic") or "/smart/home/homeapi",
            )
            client.connect()
            return client

        try:
            mqtt = await self.hass.async_add_executor_job(_create_and_connect)
        except Exception as err:
            _LOGGER.warning("MQTT 连接失败（下一次轮询重试）：%s", err)
            return
        mqtt.subscribe(topic, qos=2)
        self._mqtt = mqtt
        self._mqtt_token = token
        _LOGGER.info("MQTT 已启动 %s:%s，订阅 %s", host, port, topic)

    async def async_stop_mqtt(self) -> None:
        mqtt, self._mqtt, self._mqtt_token = self._mqtt, None, None
        if mqtt is not None:
            await self.hass.async_add_executor_job(mqtt.disconnect)

    def _on_mqtt_message(self, client, userdata, msg) -> None:
        try:
            payload = json.loads(msg.payload)
        except (TypeError, ValueError):
            return
        self.hass.loop.call_soon_threadsafe(self._handle_mqtt_message, payload)

    def _on_mqtt_connect(self, connected: bool, code: Any) -> None:
        if connected:
            _LOGGER.info("MQTT 已连接")
        else:
            _LOGGER.warning("MQTT 连接被拒绝：%s", code)

    def _on_mqtt_disconnect(self, code: Any, closing: bool = False) -> None:
        if closing:
            _LOGGER.debug("MQTT 已主动断开")
        else:
            _LOGGER.warning("MQTT 断开（%s），paho 会自动重连", code)

    @callback
    def _handle_mqtt_message(self, payload: Any) -> None:
        if not isinstance(payload, dict):
            return
        msg_type = payload.get("msgType")
        body = payload.get("msgBody")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except ValueError:
                body = None
        if not isinstance(body, dict):
            _LOGGER.debug("MQTT 下行 %s（body 不是对象）：%s", msg_type, str(payload)[:200])
            return

        if msg_type == "DevStateChange":
            device = self.device_by_uuid(str(body.get("devUuid") or ""))
            state_map = body.get("devStateMap")
            if device is None or not isinstance(state_map, dict):
                return
            device.dev_state_map.update({str(k): str(v) for k, v in state_map.items()})
            self.async_update_listeners()
        elif msg_type == "DevConnectChange":
            device = self.device_by_uuid(str(body.get("devUuid") or ""))
            if device is None:
                return
            device.is_online = _as_bool(body.get("isOnline"))
            self.async_update_listeners()
        elif msg_type == "monitorControlCallBack":
            _LOGGER.debug("控制 ack：%s", body)
        elif msg_type == "DevControlCallbackResp":
            _LOGGER.warning("控制失败 ack：%s", body)
        else:
            _LOGGER.debug("MQTT 下行 %s：%s", msg_type, str(body)[:200])
