# Copyright 2025 Google LLC All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Test cases for per-user credentials in tool calls."""

import json
import types
import unittest
from unittest import mock

from mcp.server.auth.provider import AccessToken

from analytics_mcp import coordinator, token_vault
from analytics_mcp.tools import client


def _request_context(user=None, http=True):
    request = types.SimpleNamespace(scope={"user": user}) if http else None
    return types.SimpleNamespace(request=request)


def _user(sub="google-oauth2|1"):
    return types.SimpleNamespace(
        access_token=AccessToken(
            token="auth0-token", client_id=sub, scopes=["use:mcp"]
        )
    )


class TestCallTool(unittest.IsolatedAsyncioTestCase):

    def setUp(self):
        self.seen = []

        async def fake_run_tool(name, arguments):
            # Record which credentials an API client would use.
            self.seen.append(client._user_credentials.get())
            return ["ok"]

        patcher = mock.patch.object(coordinator, "_run_tool", fake_run_tool)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _with_context(self, ctx):
        return mock.patch.object(
            type(coordinator.app),
            "request_context",
            new_callable=mock.PropertyMock,
            return_value=ctx,
        )

    async def test_stdio_uses_default_credentials(self):
        with self._with_context(_request_context(http=False)):
            result = await coordinator.call_mcp_tool("x", {})
        self.assertEqual(result, ["ok"])
        self.assertEqual(self.seen, [None])

    async def test_http_without_user_is_rejected(self):
        with self._with_context(_request_context(user=None)):
            result = await coordinator.call_mcp_tool("x", {})
        self.assertIn("Not signed in", json.loads(result[0].text)["error"])
        self.assertEqual(self.seen, [])

    async def test_http_uses_user_google_token(self):
        exchange = mock.AsyncMock(return_value="google-token")
        with self._with_context(_request_context(user=_user())):
            with mock.patch.object(
                token_vault, "get_google_access_token", exchange
            ):
                result = await coordinator.call_mcp_tool("x", {})
        self.assertEqual(result, ["ok"])
        exchange.assert_awaited_once_with(
            user_id="google-oauth2|1", auth0_access_token="auth0-token"
        )
        self.assertEqual(self.seen[0].token, "google-token")
        # The user's credentials don't leak past the call.
        self.assertIsNone(client._user_credentials.get())

    async def test_http_exchange_failure_returns_error(self):
        exchange = mock.AsyncMock(
            side_effect=token_vault.GoogleTokenError("reconnect please")
        )
        with self._with_context(_request_context(user=_user())):
            with mock.patch.object(
                token_vault, "get_google_access_token", exchange
            ):
                result = await coordinator.call_mcp_tool("x", {})
        self.assertEqual(
            json.loads(result[0].text)["error"], "reconnect please"
        )
        self.assertEqual(self.seen, [])


class TestClientCredentials(unittest.TestCase):

    def test_user_credentials_override_and_reset(self):
        with client.user_credentials("abc"):
            self.assertEqual(client._get_credentials().token, "abc")
        self.assertIsNone(client._user_credentials.get())


if __name__ == "__main__":
    unittest.main()
