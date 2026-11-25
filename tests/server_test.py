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

"""Test cases for the OAuth discovery metadata."""

import unittest

from starlette.testclient import TestClient

from analytics_mcp import server


class TestDiscovery(unittest.TestCase):

    def setUp(self):
        self.client = TestClient(server.http_app)

    def test_resource_points_clients_at_this_server(self):
        resource = self.client.get(
            "/.well-known/oauth-protected-resource/mcp/"
        ).json()
        metadata = self.client.get(
            "/.well-known/oauth-authorization-server"
        ).json()
        # RFC 8414: the issuer must equal the advertised server exactly.
        self.assertEqual(
            resource["authorization_servers"], [metadata["issuer"]]
        )
        self.assertEqual(
            metadata["authorization_endpoint"],
            f"{server.PUBLIC_BASE_URL}/authorize",
        )
        self.assertEqual(
            metadata["token_endpoint"], f"{server.AUTH0_ISSUER}oauth/token"
        )

    def test_authorize_starts_connect_flow(self):
        response = self.client.get("/authorize", follow_redirects=False)
        # No client_id/redirect_uri (or no connect client configured): error page.
        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
