"""ZFabric MCP — configuration loaded from .env"""
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env", env_file_encoding="utf-8",
        case_sensitive=False, extra="ignore",
    )

    # Auth
    zfabric_private_key_path: str = ""
    zfabric_kid: str = ""
    zfabric_client_id: str = ""

    # OAuth2 / GraphQL
    zfabric_audience_jwt: str = "https://sso.zslogin.net"
    zfabric_token_url: str = "https://sso.zslogin.net/oauth2/v1/token"
    zfabric_audience_token: str = "fabric.app.avalor.io"
    zfabric_scopes: str = "zfabric.passthrough.read zfabric.global.read zfabric.named_queries.sigeffic"
    zfabric_graphql_url: str = "https://api.us01.app.avalor.io/api/graphql"
    zfabric_graphql_name: str = "querySql"
    zfabric_authority: str = "app.avalor.io"
    zfabric_origin: str = "SIGEFFIC"
    zfabric_verify_tls: bool = True
    zfabric_timeout: int = 120

    # MCP
    mcp_host: str = "0.0.0.0"
    mcp_port: int = 8766

    @property
    def configured(self) -> bool:
        return bool(self.zfabric_private_key_path and self.zfabric_kid and self.zfabric_client_id)


settings = Settings()
