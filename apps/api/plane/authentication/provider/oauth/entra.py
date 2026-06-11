# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

# Python imports
import os
from datetime import datetime
from urllib.parse import urlencode

import pytz

# Module imports
from plane.authentication.adapter.oauth import OauthAdapter
from plane.license.utils.instance_value import get_configuration_value
from plane.authentication.adapter.error import (
    AuthenticationException,
    AUTHENTICATION_ERROR_CODES,
)


class EntraOAuthProvider(OauthAdapter):
    provider = "entra"
    scope = "openid profile email User.Read"

    def __init__(self, request, code=None, state=None, callback=None):
        (ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET, ENTRA_TENANT_ID) = get_configuration_value(
            [
                {
                    "key": "ENTRA_CLIENT_ID",
                    "default": os.environ.get("ENTRA_CLIENT_ID"),
                },
                {
                    "key": "ENTRA_CLIENT_SECRET",
                    "default": os.environ.get("ENTRA_CLIENT_SECRET"),
                },
                {
                    "key": "ENTRA_TENANT_ID",
                    "default": os.environ.get("ENTRA_TENANT_ID", "common"),
                },
            ]
        )

        self.tenant = ENTRA_TENANT_ID or "common"
        self.token_url = f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/token"
        self.userinfo_url = "https://graph.microsoft.com/v1.0/me"

        if not (ENTRA_CLIENT_ID and ENTRA_CLIENT_SECRET):
            raise AuthenticationException(
                error_code=AUTHENTICATION_ERROR_CODES["ENTRA_NOT_CONFIGURED"],
                error_message="ENTRA_NOT_CONFIGURED",
            )

        client_id = ENTRA_CLIENT_ID
        client_secret = ENTRA_CLIENT_SECRET

        redirect_uri = f"""{"https" if request.is_secure() else "http"}://{request.get_host()}/auth/entra/callback/"""
        url_params = {
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "response_mode": "query",
            "scope": self.scope,
            "state": state,
        }
        auth_url = (
            f"https://login.microsoftonline.com/{self.tenant}/oauth2/v2.0/authorize?{urlencode(url_params)}"
        )
        super().__init__(
            request,
            self.provider,
            client_id,
            self.scope,
            redirect_uri,
            auth_url,
            self.token_url,
            self.userinfo_url,
            client_secret,
            code,
            callback=callback,
        )

    def set_token_data(self):
        data = {
            "client_id": self.client_id,
            "client_secret": self.client_secret,
            "code": self.code,
            "redirect_uri": self.redirect_uri,
            "grant_type": "authorization_code",
            "scope": self.scope,
        }
        token_response = self.get_user_token(data=data, headers={"Accept": "application/json"})
        super().set_token_data(
            {
                "access_token": token_response.get("access_token"),
                "refresh_token": token_response.get("refresh_token", None),
                "access_token_expired_at": (
                    datetime.fromtimestamp(token_response.get("expires_in"), tz=pytz.utc)
                    if token_response.get("expires_in")
                    else None
                ),
                "refresh_token_expired_at": None,
                "id_token": token_response.get("id_token", ""),
            }
        )

    def set_user_data(self):
        user_info_response = self.get_user_response()
        email = user_info_response.get("mail") or user_info_response.get("userPrincipalName")
        super().set_user_data(
            {
                "email": email,
                "user": {
                    "provider_id": user_info_response.get("id"),
                    "email": email,
                    "avatar": "",
                    "first_name": user_info_response.get("givenName") or user_info_response.get("displayName"),
                    "last_name": user_info_response.get("surname"),
                    "is_password_autoset": True,
                },
            }
        )
