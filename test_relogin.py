"""Offline tests for shared token renewal. Run with python -m unittest test_relogin."""

import asyncio
import unittest
from unittest.mock import AsyncMock

from test_ziroom import ZiroomApi
from ziroom.api import ZiroomApiError, ZiroomAuthError, ZiroomConnectionError
from ziroom.const import AUTH_PATH, CONTROL_PATH, LOGIN_PATH, MQTT_MSG_PATH


class ReloginTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.api = ZiroomApi(None, token="old", uid="user", auto_relogin=True)
        self.api._post_gateway = AsyncMock()
        self.api._post_new = AsyncMock(side_effect=AssertionError("unexpected fallback"))

    def control(self, device="lamp"):
        return self.api.async_control_device("home", device, "light", "off", allow_control=True)

    async def test_group_and_poll_share_login(self):
        commands = {}
        ready = asyncio.Barrier(15)

        async def gateway(path, payload, token=None):
            if path == LOGIN_PATH:
                return {"token": "new", "uid": "user"}
            if path == CONTROL_PATH:
                commands.setdefault(payload["devUuid"], []).append((token, payload["sno"]))
            if token == "old":
                await ready.wait()
                raise ZiroomApiError("expired", 40005)
            self.assertEqual(token, "new")
            return {}

        self.api._post_gateway.side_effect = gateway
        async with asyncio.timeout(3):
            await asyncio.gather(
                *(self.control(str(i)) for i in range(13)),
                self.api.async_ensure_token(),
                self.api.async_get_mqtt_info("home"),
            )
        paths = [call.args[0] for call in self.api._post_gateway.await_args_list]
        self.assertEqual(paths.count(LOGIN_PATH), 1)
        self.assertEqual(paths.count(AUTH_PATH), 1)
        self.assertEqual(paths.count(MQTT_MSG_PATH), 2)
        self.assertEqual(len(commands), 13)
        for calls in commands.values():
            self.assertEqual(calls, [("old", calls[0][1]), ("new", calls[0][1])])

    async def test_late_failure_shares_failed_login_then_can_recover(self):
        release = asyncio.Event()

        async def gateway(path, payload, token=None):
            if payload.get("devUuid") == "late":
                await release.wait()
            if token == "old":
                raise ZiroomApiError("expired", "40005")
            return {}

        self.api._post_gateway.side_effect = gateway
        self.api.async_login = AsyncMock(side_effect=ZiroomAuthError("failed"))
        late = asyncio.create_task(self.control("late"))
        with self.assertRaises(ZiroomAuthError):
            await self.control()
        release.set()
        with self.assertRaises(ZiroomAuthError):
            await late
        self.api.async_login.assert_awaited_once()
        self.api.async_login.side_effect = lambda: setattr(self.api, "token", "new")
        await self.control()
        self.assertEqual(self.api.async_login.await_count, 2)

    async def test_cancelled_waiter_does_not_cancel_login(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def login():
            started.set()
            await release.wait()
            self.api.token = "new"

        self.api.async_login = AsyncMock(side_effect=login)
        expired = ZiroomApiError("expired", "40005")
        self.api._post_gateway.side_effect = [expired, expired, {}]
        first = asyncio.create_task(self.control())
        await asyncio.wait_for(started.wait(), 2)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        release.set()
        await self.control("other")
        self.api.async_login.assert_awaited_once()

    async def test_second_expiry_stops(self):
        expired = ZiroomApiError("expired", "40005")
        self.api._post_gateway.side_effect = [expired, {"token": "new", "uid": "user"}, expired]
        with self.assertRaises(ZiroomApiError):
            await self.control()
        self.assertEqual(self.api._post_gateway.await_count, 3)

    async def test_no_automatic_login(self):
        self.api.auto_relogin = False
        self.api._post_gateway.side_effect = ZiroomApiError("expired", 40005)
        with self.assertRaises(ZiroomAuthError):
            await self.control()
        self.api._post_gateway.assert_awaited_once()

    async def test_no_replay_on_other_errors(self):
        for error in (ZiroomApiError("busy", 500), ZiroomConnectionError(), TimeoutError()):
            self.api._post_gateway.reset_mock()
            self.api._post_gateway.side_effect = error
            with self.assertRaises(type(error)):
                await self.control()
            self.api._post_gateway.assert_awaited_once()

    async def test_late_expiry_reuses_new_token(self):
        started, release = asyncio.Event(), asyncio.Event()

        async def gateway(path, payload, token=None):
            if path == LOGIN_PATH:
                return {"token": "new", "uid": "user"}
            if token == "old":
                if path == MQTT_MSG_PATH:
                    started.set()
                    await release.wait()
                raise ZiroomApiError("expired", 40005)
            self.assertEqual(token, "new")
            return {}

        self.api._post_gateway.side_effect = gateway
        late = asyncio.create_task(self.api.async_get_mqtt_info("home"))
        await asyncio.wait_for(started.wait(), 2)
        await self.control()
        release.set()
        await late
        paths = [call.args[0] for call in self.api._post_gateway.await_args_list]
        self.assertEqual(paths, [MQTT_MSG_PATH, CONTROL_PATH, LOGIN_PATH, CONTROL_PATH, MQTT_MSG_PATH])
