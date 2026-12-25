"""API interactions for ziroom integration."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import uuid
from dataclasses import dataclass
from typing import Any

from aiohttp import ClientError, ClientSession, ClientTimeout
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .control import (
    ControlDisabled,
    build_control_request,
    build_mqtt_payload,
)
from .const import (
    AGREEMENT_VER,
    APP_TYPE,
    DEFAULT_IDENTITY,
    IDENTITIES,
    APP_VERSION,
    AUTH_PATH,
    BASE_URL,
    CLIENT_TYPE,
    CODE_PASSWORD_ERROR,
    CODE_TOKEN_EXPIRED,
    CODE_VCODE_ERROR,
    DES_IV,
    DES_KEY,
    CONTROL_PATH,
    DEVICE_DETAIL_PATH,
    ALL_DEVICE_LIST_PATH,
    ALL_DEVICE_LIST_VERSION,
    DEVICE_LIST_PATH,
    DEVICE_LIST_VERSION,
    ROOM_LIST_PATH,
    RUMOR_LIST_PATH,
    RUMOR_LIST_VERSION,
    HOME_LIST_PATH,
    LOGIN_PATH,
    MQTT_MSG_PATH,
    PASSWORD_PREFIX,
    PASSWORD_SUFFIX,
    SMS_CODE_PATH,
    SMS_LOGIN_PATH,
    USER_AGENT,
)

_LOGGER = logging.getLogger(__name__)

_TIMEOUT = ClientTimeout(total=20)


def auto_relogin_for(identity: str) -> bool:
    return identity != "ziroom"


_OK_CODES = {"200", "20000", "success", "0"}
_EMPTY_CODES = {"114005"}


class ZiroomError(Exception):
    """Base error."""


class ZiroomAuthError(ZiroomError):
    """Exception raised for authentication failure."""


class ZiroomApiError(ZiroomError):
    """Exception raised when the server returns a business error."""

    def __init__(self, message: str, code: Any = None, path: str = "") -> None:
        super().__init__(f"{path} -> code={code} message={message}")
        self.code = code
        self.message = message
        self.path = path


class ZiroomConnectionError(ZiroomError):
    """Exception raised for network connection error."""


def _cipher() -> Cipher:
    return Cipher(algorithms.TripleDES(DES_KEY * 3), modes.CBC(DES_IV))


def _pad(data: bytes) -> bytes:
    n = 8 - len(data) % 8
    return data + bytes([n]) * n


def _unpad(data: bytes) -> bytes:
    if not data:
        raise ZiroomApiError("empty plaintext after decrypt")
    n = data[-1]
    if not 1 <= n <= 8 or data[-n:] != bytes([n]) * n:
        raise ZiroomApiError("bad PKCS5 padding after decrypt")
    return data[:-n]


def des_encrypt(obj: Any) -> str:
    """JSON -> DES/CBC/PKCS5 -> lowercase hex."""
    plain = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    enc = _cipher().encryptor()
    return (enc.update(_pad(plain)) + enc.finalize()).hex()


def des_decrypt(hexstr: str) -> Any:
    """Lowercase/uppercase hex -> DES -> JSON."""
    ct = bytes.fromhex(hexstr.strip())
    dec = _cipher().decryptor()
    raw = _unpad(dec.update(ct) + dec.finalize())
    return json.loads(raw.decode("utf-8"))


def md5_hex(text: str) -> str:
    """32-character lowercase hex MD5."""
    return hashlib.md5(text.encode("utf-8")).hexdigest()


def build_password(password: str) -> str:
    """Build the password field sent to the server."""
    return md5_hex(f"{PASSWORD_PREFIX}{password}{PASSWORD_SUFFIX}")


def build_request_id() -> str:
    """Build a request id."""
    return uuid.uuid4().hex


class ZiroomDevice:
    """A class to represent a Ziroom device."""

    __slots__ = (
        "dev_uuid",
        "name",
        "prod_type_id",
        "prod_type_name",
        "model_code",
        "model_name",
        "dev_type_id",
        "dev_number",
        "room_id",
        "room_name",
        "is_online",
        "state",
        "dev_state_map",
        "group_info_map",
        "is_experience",
        "raw",
    )

    def __init__(self, raw: dict[str, Any]) -> None:
        self.raw = raw
        self.dev_uuid = str(
            raw.get("commonId")
            or raw.get("devUuid")
            or raw.get("deviceId")
            or raw.get("devId")
            or ""
        )
        self.name = str(
            raw.get("commonName")
            or raw.get("devName")
            or raw.get("deviceName")
            or self.dev_uuid
        )
        self.is_experience = bool(raw.get("isExperienceDevice")) or self.dev_uuid.endswith("_EXP")
        self.prod_type_id = str(raw.get("prodTypeId") or "")
        self.prod_type_name = str(raw.get("prodTypeName") or "")
        self.model_code = str(raw.get("modelCode") or "")
        self.model_name = str(raw.get("modelName") or "")
        self.dev_type_id = str(raw.get("devTypeId") or "")
        self.dev_number = str(raw.get("devNumber") or "")
        self.room_id = str(raw.get("rid") or "")
        self.room_name = str(raw.get("rname") or raw.get("areaName") or "")
        self.is_online = bool(raw.get("online") or raw.get("isOnline"))
        self.state = raw.get("state")
        self.dev_state_map = raw.get("devStateMap") or {}
        self.group_info_map = raw.get("groupInfoMap") or {}

    @property
    def unique_key(self) -> str:
        return self.dev_uuid or f"{self.prod_type_id}:{self.name}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "dev_uuid": self.dev_uuid,
            "name": self.name,
            "prod_type_id": self.prod_type_id,
            "prod_type_name": self.prod_type_name,
            "model_code": self.model_code,
            "model_name": self.model_name,
            "dev_type_id": self.dev_type_id,
            "dev_number": self.dev_number,
            "room_id": self.room_id,
            "room_name": self.room_name,
            "is_online": self.is_online,
            "is_experience": self.is_experience,
            "state": self.state,
            "dev_state_map": self.dev_state_map,
            "group_codes": sorted(self.group_info_map) if self.group_info_map else [],
        }

    def __repr__(self) -> str:
        return (
            f"<ZiroomDevice {self.name} uuid={self.dev_uuid} "
            f"type={self.prod_type_name or self.prod_type_id} online={self.is_online}>"
        )


@dataclass
class _LoginAttempt:
    """Requests started together share one login, even if a late 40005 arrives."""

    task: asyncio.Task[None] | None = None


class ZiroomApi:
    """A class to represent the Ziroom API."""

    def __init__(
        self,
        session: ClientSession,
        phone: str = "",
        password: str = "",
        imei: str | None = None,
        token: str | None = None,
        uid: str | None = None,
        app_version: str = APP_VERSION,
        auto_relogin: bool = False,
        identity: str = DEFAULT_IDENTITY,
    ) -> None:
        self._session = session
        self.phone = phone
        self.password = password
        self.imei = imei or uuid.uuid4().hex[:16]
        self.token = token
        self.uid = uid
        self.app_version = app_version
        self.auto_relogin = auto_relogin
        self._login_attempt = _LoginAttempt()
        self.identity = identity if identity in IDENTITIES else DEFAULT_IDENTITY

    def _headers(self, token: str | None = None, new_stack: bool = False) -> dict[str, str]:
        common = {
            "Accept": "application/json",
            "Content-Type": "application/json;charset=UTF-8",
            "Client-Version": self.app_version,
            "Sys": IDENTITIES[self.identity]["sys"],
            "client-id": IDENTITIES[self.identity]["client_id"],
            "bu": IDENTITIES[self.identity]["bu"],
            "Request-Id": build_request_id(),
            "User-Agent": USER_AGENT,
        }
        if new_stack:
            common.update(
                {
                    "appVersion": self.app_version,
                    "osVersion": "12",
                    "phoneName": USER_AGENT,
                    "imei": self.imei,
                    "timeStamp": str(int(uuid.uuid4().int % 10**13)),
                }
            )
        else:
            common.update(
                {
                    "Client-Type": CLIENT_TYPE,
                    "appType": APP_TYPE,
                    "IMEI": self.imei,
                    "longitude": "",
                    "latitude": "",
                    "agreement-ver": AGREEMENT_VER,
                }
            )
        if token:
            common["token"] = token
        return common

    async def _post_gateway(
        self, path: str, payload: dict[str, Any], token: str | None = None
    ) -> dict[str, Any]:
        url = f"{BASE_URL}{path}"
        body = des_encrypt(payload)
        try:
            async with self._session.post(
                url, data=body.encode(), headers=self._headers(token), timeout=_TIMEOUT
            ) as resp:
                text = await resp.text()
                status = resp.status
        except ClientError as err:
            raise ZiroomConnectionError(f"{path}: {err}") from err
        try:
            data = des_decrypt(text)
        except Exception as err:
            if status >= 400:
                raise ZiroomApiError(
                    f"HTTP {status}：{text[:200]!r}", code=f"http_{status}", path=path
                ) from err
            raise ZiroomApiError(
                f"响应不是 DES hex（可能被风控拦截或走了别的栈）：{text[:200]!r}",
                path=path,
            ) from err
        return self._check(data, path)

    async def _post_new(
        self, path: str, payload: dict[str, Any], token: str | None = None
    ) -> dict[str, Any]:
        url = f"{BASE_URL}{path}"
        headers = self._headers(token, new_stack=True)
        headers["timeStamp"] = str(int(_now_ms()))
        try:
            async with self._session.post(
                url, json=payload, headers=headers, timeout=_TIMEOUT
            ) as resp:
                text = await resp.text()
                status = resp.status
        except ClientError as err:
            raise ZiroomConnectionError(f"{path}: {err}") from err
        try:
            data = json.loads(text)
        except ValueError:
            if status >= 400:
                raise ZiroomApiError(
                    f"HTTP {status}：{text[:200]!r}", code=f"http_{status}", path=path
                ) from None
            _LOGGER.debug("%s 新栈返回非 JSON，回退网关栈：%s", path, text[:120])
            return await self._post_gateway(path, payload, token)
        return self._check(data, path)

    async def _login_once(self, attempt: _LoginAttempt) -> None:
        # No await between checking and publishing the task on HA's event loop.
        if attempt.task is None:
            attempt.task = asyncio.create_task(self.async_login())
            attempt.task.add_done_callback(self._login_finished)
        # Cancelling one command must not cancel login for the other commands.
        await asyncio.shield(attempt.task)

    def _login_finished(self, task: asyncio.Task[None]) -> None:
        if not task.cancelled():
            task.exception()  # Retrieve errors even if all waiters were cancelled.
        self._login_attempt = _LoginAttempt()

    async def _post_home(
        self, path: str, payload: dict[str, Any], token: str | None = None
    ) -> dict[str, Any]:
        attempt = self._login_attempt
        try:
            return await self._post_home_once(path, payload, token)
        except ZiroomApiError as err:
            if str(err.code) != CODE_TOKEN_EXPIRED:
                raise
            if not self.auto_relogin:
                raise ZiroomAuthError(f"{err}，请到集成页面重新登录") from err
        if token == self.token:
            await self._login_once(attempt)
        # Reuse the original command (including sno), without recursive retries.
        return await self._post_home_once(path, payload, self.token)

    async def _post_home_once(
        self, path: str, payload: dict[str, Any], token: str | None = None
    ) -> dict[str, Any]:
        try:
            return await self._post_gateway(path, payload, token)
        except ZiroomApiError as err:
            if (
                path == CONTROL_PATH
                or str(err.code) == CODE_TOKEN_EXPIRED
                or str(err.code).startswith("http_4")
            ):
                raise
            _LOGGER.debug("%s 网关栈失败（%s），回退新栈", path, err)
            return await self._post_new(path, payload, token)

    @staticmethod
    def _check(data: Any, path: str) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise ZiroomApiError(f"意外响应类型 {type(data).__name__}", path=path)

        code = str(data.get("code"))
        message = data.get("message")
        if code in _EMPTY_CODES:
            return {}
        if code not in _OK_CODES and message != "success":
            raise ZiroomApiError(str(message or data), code=code, path=path)

        inner: Any = data.get("data")
        if inner is None:
            inner = data.get("resp")
        if inner is None:
            inner = data

        if isinstance(inner, dict) and "resp" in inner:
            icode = str(inner.get("code"))
            if icode not in _OK_CODES:
                raise ZiroomApiError(
                    str(inner.get("message") or inner), code=icode, path=path
                )
            inner = inner["resp"]
        if isinstance(inner, dict) and inner.get("data") is not None:
            inner = inner["data"]

        return inner if isinstance(inner, dict) else {"_list": inner}

    async def async_login(self, phone: str | None = None, password: str | None = None) -> None:
        if phone is not None:
            self.phone = phone
        if password is not None:
            self.password = password
        payload = {"phone": self.phone, "password": build_password(self.password)}
        try:
            data = await self._post_gateway(LOGIN_PATH, payload)
        except ZiroomApiError as err:
            if str(err.code) in (CODE_PASSWORD_ERROR, CODE_VCODE_ERROR) or "密码" in str(err):
                raise ZiroomAuthError(f"登录失败（{err.code}）：{err}") from err
            raise
        token = data.get("token")
        uid = data.get("uid")
        if not token or not uid:
            raise ZiroomAuthError(f"登录响应缺少 token/uid：{list(data)[:10]}")
        self.token = str(token)
        self.uid = str(uid)
        _LOGGER.debug("ziroom login ok uid=%s", self.uid)

    async def async_login_sms(self, phone: str, ivcode: str) -> None:
        data = await self._post_gateway(
            SMS_LOGIN_PATH, {"phone": phone, "ivcode": ivcode, "needDefaultPassword": "1"}
        )
        self.token = str(data.get("token") or "")
        self.uid = str(data.get("uid") or "")
        self.phone = phone
        if not self.token or not self.uid:
            raise ZiroomAuthError(f"短信登录响应缺少 token/uid：{list(data)[:10]}")

    async def async_request_sms_code(self, phone: str, type_: str = "1") -> dict[str, Any]:
        return await self._post_gateway(SMS_CODE_PATH, {"phone": phone, "type": type_})

    async def async_verify_token(self) -> bool:
        try:
            await self._post_gateway(AUTH_PATH, {}, token=self.token)
        except ZiroomApiError as err:
            if str(err.code) != CODE_TOKEN_EXPIRED:
                raise
            return False
        return True

    async def async_ensure_token(self) -> None:
        token = self.token
        attempt = self._login_attempt
        if token and await self.async_verify_token():
            return
        if token != self.token:
            return
        if not self.auto_relogin and (token or self.uid):
            raise ZiroomAuthError("登录已失效，这个身份不自动登录，请到集成页面重新登录")
        await self._login_once(attempt)

    async def async_get_homes(self) -> list[dict[str, Any]]:
        data = await self._post_home(HOME_LIST_PATH, {"uid": self.uid}, token=self.token)
        return _extract_homes(data)

    async def async_get_rooms(self, hid: str) -> list[dict[str, Any]]:
        data = await self._post_home(
            ROOM_LIST_PATH, {"hid": hid, "uid": self.uid, "groupType": ""}, token=self.token
        )
        rooms = data.get("_list") if isinstance(data, dict) else data
        return [r for r in (rooms or []) if isinstance(r, dict)]

    async def async_get_devices(self, hid: str) -> list[ZiroomDevice]:
        devices: dict[str, ZiroomDevice] = {}

        def merge(raw: dict[str, Any]) -> None:
            device = ZiroomDevice(raw)
            if not device.dev_uuid:
                return
            old = devices.get(device.dev_uuid)
            if old is None or (not old.dev_state_map and device.dev_state_map):
                devices[device.dev_uuid] = device

        page = 1
        while True:
            data = await self._post_home(
                ALL_DEVICE_LIST_PATH,
                {
                    "hid": hid,
                    "uid": self.uid,
                    "version": ALL_DEVICE_LIST_VERSION,
                    "cityName": "北京",
                    "userRoleType": 1,
                    "filterMultiswitch": 0,
                    "pageNum": page,
                    "pageSize": 20,
                },
                token=self.token,
            )
            rows = data.get("allRoomDeviceWrapper") or data.get("_list") or []
            for raw in rows:
                if isinstance(raw, dict):
                    merge(raw)
            total = int(data.get("totalCount") or 0)
            if not rows or page * 20 >= total:
                break
            page += 1

        try:
            data = await self._post_home(
                RUMOR_LIST_PATH,
                {
                    "uid": self.uid,
                    "hid": hid,
                    "version": RUMOR_LIST_VERSION,
                    "roomGroupId": "",
                    "filterRid": "",
                    "filterScreenType": "",
                },
                token=self.token,
            )
        except ZiroomError as err:
            _LOGGER.debug("设备管理列表失败（可忽略）：%s", err)
        else:
            for raw in _extract_device_list(data):
                merge(raw)

        return [d for d in devices.values() if not d.is_experience]

    async def async_get_device_detail(self, hid: str, dev_uuid: str) -> dict[str, Any]:
        return await self._post_home(
            DEVICE_DETAIL_PATH,
            {"hid": hid, "uid": self.uid, "devUuid": dev_uuid, "groupId": "", "isGroup": "0", "version": 19},
            token=self.token,
        )

    async def async_get_control_map(self, hid: str, dev_uuid: str) -> dict[str, Any]:
        groups: dict[str, Any] = {}
        detail = await self.async_get_device_detail(hid, dev_uuid)
        groups.update(detail.get("groupInfoMap") or {})
        for room in await self.async_get_rooms(hid):
            try:
                data = await self._post_home(
                    DEVICE_LIST_PATH,
                    {
                        "hid": hid,
                        "uid": self.uid,
                        "rid": room.get("rid", ""),
                        "areaTypeCode": room.get("areaTypeCode", ""),
                        "version": DEVICE_LIST_VERSION,
                    },
                    token=self.token,
                )
            except ZiroomError:
                continue
            for raw in _extract_device_list(data):
                if str(raw.get("commonId") or raw.get("devUuid") or "") != dev_uuid:
                    continue
                for code, group in (raw.get("groupInfoMap") or {}).items():
                    groups.setdefault(code, group)
        return _normalize_groups(groups)

    async def async_get_control_maps(
        self, hid: str, devices: list[ZiroomDevice] | None = None
    ) -> dict[str, dict[str, Any]]:
        if devices is None:
            devices = await self.async_get_devices(hid)

        room_groups: dict[str, dict[str, Any]] = {}
        for room in await self.async_get_rooms(hid):
            try:
                data = await self._post_home(
                    DEVICE_LIST_PATH,
                    {
                        "hid": hid,
                        "uid": self.uid,
                        "rid": room.get("rid", ""),
                        "areaTypeCode": room.get("areaTypeCode", ""),
                        "version": DEVICE_LIST_VERSION,
                    },
                    token=self.token,
                )
            except ZiroomError:
                continue
            for raw in _extract_device_list(data):
                uuid = str(raw.get("commonId") or raw.get("devUuid") or "")
                if uuid and raw.get("groupInfoMap"):
                    room_groups.setdefault(uuid, {}).update(raw["groupInfoMap"])

        result: dict[str, dict[str, Any]] = {}
        for device in devices:
            groups: dict[str, Any] = {}
            try:
                detail = await self.async_get_device_detail(hid, device.dev_uuid)
            except ZiroomError as err:
                _LOGGER.debug("设备详情失败 %s：%s", device.dev_uuid, err)
                detail = {}
            groups.update(detail.get("groupInfoMap") or {})
            for extra in (
                room_groups.get(device.dev_uuid) or {},
                device.raw.get("groupInfoMap") or {},
            ):
                for code, group in extra.items():
                    groups.setdefault(code, group)
            result[device.dev_uuid] = _normalize_groups(groups)
        return result

    async def async_get_mqtt_info(self, hid: str) -> dict[str, Any]:
        return await self._post_home(MQTT_MSG_PATH, {"hid": hid, "uid": self.uid}, token=self.token)

    async def async_control_device(
        self,
        hid: str,
        dev_uuid: str,
        prod_type_id: str,
        oper_code: str,
        param: Any = None,
        *,
        allow_control: bool = False,
        mqtt: Any = None,
    ) -> dict[str, Any]:
        if not allow_control:
            raise ControlDisabled(
                "控制被禁用：async_control_device 会真正改变设备状态，"
                "确认要下发时显式传 allow_control=True。"
            )
        req = build_control_request(
            oper_code=oper_code,
            dev_uuid=dev_uuid,
            prod_type_id=prod_type_id,
            hid=hid,
            param=param,
            uid=self.uid,
        )
        if mqtt is not None:
            mqtt.publish_control(build_mqtt_payload(req), allow_control=True)
            return {"channel": "mqtt", "sno": req["sno"]}
        data = await self._post_home(CONTROL_PATH, req, token=self.token)
        return {"channel": "http", "sno": req["sno"], "resp": data}

    def serialize(self) -> dict[str, Any]:
        return {
            "phone": self.phone,
            "password": self.password,
            "imei": self.imei,
            "token": self.token,
            "uid": self.uid,
        }


def _now_ms() -> int:
    import time

    return int(time.time() * 1000)


def _normalize_groups(groups: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for code, group in (groups or {}).items():
        if not isinstance(group, dict):
            continue
        result[code] = {
            "group_name": group.get("groupName"),
            "group_type": group.get("groupType"),
            "elements": [
                {
                    "oper_code": element.get("prodOperCode"),
                    "state_code": element.get("prodStateCode"),
                    "name": element.get("elementName"),
                    "element_type": element.get("elementType"),
                    "value": element.get("value"),
                    "param_value": element.get("paramValue"),
                    "min": element.get("minValue"),
                    "max": element.get("maxValue"),
                    "step": element.get("stepCount"),
                }
                for element in (group.get("devElementList") or [])
                if isinstance(element, dict)
            ],
        }
    return result


def _extract_homes(data: Any) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            if "hid" in node and node.get("hid") not in (None, "", 0):
                found.append(node)
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(data)
    seen: set[str] = set()
    homes: list[dict[str, Any]] = []
    for item in found:
        hid = str(item.get("hid"))
        if hid in seen:
            continue
        seen.add(hid)
        homes.append(
            {
                "hid": hid,
                "name": str(
                    item.get("hname")
                    or item.get("homeName")
                    or item.get("houseName")
                    or item.get("name")
                    or item.get("adress")
                    or item.get("address")
                    or f"家庭 {hid}"
                ),
                "address": str(item.get("adress") or item.get("address") or ""),
                "device_num": item.get("deviceNum"),
                "raw": item,
            }
        )
    return homes


def _extract_device_list(data: Any) -> list[dict[str, Any]]:
    if isinstance(data, dict):
        for key in (
            "allRoomDeviceWrapper",
            "commonDeviceList",
            "deviceList",
            "list",
            "roomDeviceList",
            "_list",
        ):
            value = data.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
        for value in data.values():
            if isinstance(value, dict):
                nested = _extract_device_list(value)
                if nested:
                    return nested
    elif isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []
