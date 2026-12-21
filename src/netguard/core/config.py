"""Strict YAML settings. Validate resolved networks again after automatic discovery."""

from __future__ import annotations

import os
import re
import stat
import warnings
from ipaddress import IPv4Address, IPv4Network, ip_address
from pathlib import Path
from typing import Annotated, Literal, Self

import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PositiveFloat,
    PositiveInt,
    SecretStr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)
from yaml.events import AliasEvent

from netguard.core.models import ConfigError, UnsafeNetworkError, full_mac

_PRIVATE = tuple(
    IPv4Network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
)
_ENV = re.compile(r"\$\{([a-zA-Z_][a-zA-Z_0-9]*)\}")
_SECRET_KEYS = {"bot_token", "chat_id", "webhook_url", "auth_token"}
Level = Literal["info", "low", "medium", "high", "critical"]
Port = Annotated[int, Field(ge=1, le=65535)]
ClockTime = Annotated[str, Field(pattern=r"^([01]\d|2[0-3]):[0-5]\d$")]
NonEmpty = Annotated[str, Field(min_length=1)]


def validate_subnet_safety(
    subnet: str, allow_public: bool, owns: bool, max_hosts: int
) -> IPv4Network:
    """Count all addresses, including network and broadcast. Overrides never lift the cap."""
    try:
        network = IPv4Network(subnet, strict=True)
    except ValueError:
        raise UnsafeNetworkError("expected an aligned IPv4 subnet") from None
    if network.num_addresses > max_hosts:
        raise UnsafeNetworkError("address count exceeds safety.max_hosts")
    if not any(network.subnet_of(block) for block in _PRIVATE) and not (allow_public and owns):
        raise UnsafeNetworkError("public range requires --allow-public-range and ownership")
    return network


def state_directory() -> Path:
    value = os.getenv("STATE_DIRECTORY")
    return Path(value) if value else Path.home() / ".local" / "share" / "netguard"


class Settings(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        strict=True,
        validate_default=True,
        allow_inf_nan=False,
        hide_input_in_errors=True,
    )


class NetworkConfig(Settings):
    interface: NonEmpty = "auto"
    subnet: NonEmpty = "auto"
    gateway_ip: str = "auto"

    @field_validator("gateway_ip")
    @classmethod
    def valid_gateway(cls, value: str) -> str:
        return value if value == "auto" else str(IPv4Address(value))


class ScanConfig(Settings):
    arp_interval_seconds: int = Field(default=120, ge=30)
    arp_rounds: PositiveInt = 3
    arp_timeout_seconds: PositiveFloat = 2.0
    offline_after_missed_scans: PositiveInt = 3
    port_scan_interval_minutes: int = Field(default=60, ge=5)
    port_scan_concurrency: PositiveInt = 100
    port_connect_timeout_seconds: PositiveFloat = 1.0
    max_probes_per_second: PositiveInt = 200
    backend: Literal["auto", "scapy", "arp_table", "nmap", "demo"] = "auto"


class PortsConfig(Settings):
    profile: Literal["risky", "extended", "custom"] = "risky"
    custom: list[Port] = Field(default_factory=list)

    @field_validator("custom")
    @classmethod
    def check_ports(cls, value: list[int], info: ValidationInfo) -> list[int]:
        if info.data.get("profile") == "custom" and not value:
            raise ValueError("provide at least one custom port")
        if len(set(value)) != len(value):
            raise ValueError("duplicate port")
        return value


class QuietHours(Settings):
    enabled: bool = False
    start: ClockTime = "23:00"
    end: ClockTime = "07:00"
    min_severity: Level = "high"


class ConsoleConfig(Settings):
    enabled: bool = True


def _required(value: SecretStr, info: ValidationInfo) -> SecretStr:
    if info.data.get("enabled") and not value.get_secret_value().strip():
        raise ValueError("required for enabled channel")
    return value


class TelegramConfig(Settings):
    enabled: bool = False
    bot_token: SecretStr = SecretStr("")
    chat_id: SecretStr = SecretStr("")

    check_secrets = field_validator("bot_token", "chat_id")(_required)


class DiscordConfig(Settings):
    enabled: bool = False
    webhook_url: SecretStr = SecretStr("")

    @field_validator("webhook_url")
    @classmethod
    def check_webhook(cls, value: SecretStr, info: ValidationInfo) -> SecretStr:
        _required(value, info)
        url = value.get_secret_value()
        if url and not re.fullmatch(
            r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/[\w.-]+",
            url,
        ):
            raise ValueError("expected an HTTPS Discord webhook")
        return value


class Channels(Settings):
    console: ConsoleConfig = Field(default_factory=ConsoleConfig)
    telegram: TelegramConfig = Field(default_factory=TelegramConfig)
    discord: DiscordConfig = Field(default_factory=DiscordConfig)


class AlertsConfig(Settings):
    baseline_learning_minutes: int = Field(default=10, ge=0)
    min_severity: Level = "low"
    cooldown_minutes: int = Field(default=60, ge=0)
    quiet_hours: QuietHours = Field(default_factory=QuietHours)
    notify_on_device_offline: Literal["none", "trusted_only", "all"] = "trusted_only"
    randomized_mac_new_device_severity: Level = "low"
    gateway_multi_ip_exceptions: list[Annotated[str, AfterValidator(full_mac)]] = Field(
        default_factory=list
    )
    channels: Channels = Field(default_factory=Channels)


class RulesConfig(Settings):
    scan: ScanConfig = Field(default_factory=ScanConfig)
    alerts: AlertsConfig = Field(default_factory=AlertsConfig)


class FingerprintConfig(Settings):
    reverse_dns: bool = True
    mdns: bool = False
    netbios: bool = False
    dns_timeout_seconds: PositiveFloat = 1.0


class DatabaseConfig(Settings):
    path: NonEmpty = "auto"

    @field_validator("path")
    @classmethod
    def resolve_path(cls, value: str) -> str:
        if value == "auto":
            return str(state_directory() / "netguard.db")
        return str(Path(value).expanduser())


class RetentionConfig(Settings):
    alerts_days: PositiveInt = 90
    ip_history_days: PositiveInt = 180
    scans_days: PositiveInt = 30


class LoggingConfig(Settings):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    file: NonEmpty = "auto"
    max_bytes: PositiveInt = 5_000_000
    backups: PositiveInt = 3

    @field_validator("file")
    @classmethod
    def resolve_file(cls, value: str) -> str:
        if value == "auto":
            return str(state_directory() / "netguard.log")
        return str(Path(value).expanduser())


class WebConfig(Settings):
    enabled: bool = False
    host: str = "127.0.0.1"
    port: Port = 8080
    auth_token: SecretStr = SecretStr("")
    enable_docs: bool = False

    @field_validator("host")
    @classmethod
    def valid_host(cls, value: str) -> str:
        return str(ip_address(value))

    @field_validator("auth_token")
    @classmethod
    def check_bind(cls, value: SecretStr, info: ValidationInfo) -> SecretStr:
        host = info.data.get("host")
        if host and not ip_address(host).is_loopback and not value.get_secret_value().strip():
            raise ValueError("required for non-loopback bind")
        return value


class SafetyConfig(Settings):
    i_own_this_network: bool = False
    max_hosts: PositiveInt = 1024


class Config(RulesConfig):
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    ports: PortsConfig = Field(default_factory=PortsConfig)
    fingerprint: FingerprintConfig = Field(default_factory=FingerprintConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    retention: RetentionConfig = Field(default_factory=RetentionConfig)
    logging: LoggingConfig = Field(default_factory=LoggingConfig)
    web: WebConfig = Field(default_factory=WebConfig)
    safety: SafetyConfig = Field(default_factory=SafetyConfig)

    @model_validator(mode="after")
    def validate_network(self, info: ValidationInfo) -> Self:
        if self.network.subnet != "auto":
            try:
                validate_subnet_safety(
                    self.network.subnet,
                    (info.context or {}).get("allow_public", False),
                    self.safety.i_own_this_network,
                    self.safety.max_hosts,
                )
            except UnsafeNetworkError as exc:
                raise ValueError(f"network.subnet: {exc}") from None
        return self

    def secrets(self) -> tuple[str, ...]:
        channels = self.alerts.channels
        values = (
            channels.telegram.bot_token,
            channels.telegram.chat_id,
            channels.discord.webhook_url,
            self.web.auth_token,
        )
        return tuple(value.get_secret_value() for value in values if value.get_secret_value())


def _expand(value: object, path: str = "") -> object:
    if isinstance(value, dict):
        return {k: _expand(v, f"{path}.{k}".lstrip(".")) for k, v in value.items()}
    if isinstance(value, list):
        return [_expand(v, f"{path}.{i}") for i, v in enumerate(value)]
    if isinstance(value, str):
        missing = any(not os.getenv(key) for key in _ENV.findall(value))
        if missing:
            if path.split(".")[-1] in _SECRET_KEYS:
                return ""
            raise ConfigError(f"{path}: missing environment variable")
        return _ENV.sub(lambda m: os.environ[m[1]], value)
    return value


def _contains_secret(value: object) -> bool:
    return isinstance(value, dict) and any(
        (key in _SECRET_KEYS and isinstance(item, str) and bool(_ENV.sub("", item)))
        or _contains_secret(item)
        for key, item in value.items()
    )


def load_config(path: Path | None = None, *, allow_public: bool = False) -> Config:
    """Expand string values after safe parsing. Never include raw YAML or secrets in errors."""
    data: object = {}
    try:
        if path is not None:
            with path.open(encoding="utf-8") as stream:
                text = stream.read()
                events = yaml.parse(text, Loader=yaml.SafeLoader)
                if any(isinstance(event, AliasEvent) for event in events):
                    raise ConfigError("config: YAML aliases are unsupported")
                data = yaml.safe_load(text)
                if data is None:
                    data = {}
                if _contains_secret(data):
                    if os.name == "nt":
                        warnings.warn(
                            "Config contains plaintext secrets. Verify the Windows file ACL "
                            "restricts access or use environment variables.",
                            stacklevel=2,
                        )
                    elif os.fstat(stream.fileno()).st_mode & stat.S_IROTH:
                        warnings.warn(
                            "World-readable config contains secrets. Use chmod 600.", stacklevel=2
                        )
        return Config.model_validate(_expand(data), context={"allow_public": allow_public})
    except ValidationError as exc:
        errors = [
            f"{'.'.join(map(str, item['loc'])) or 'config'}: {item['msg']}"
            for item in exc.errors(include_input=False)
        ]
        raise ConfigError("\n".join(errors)) from None
    except FileNotFoundError:
        raise ConfigError(f"configuration file not found: {path}") from None
    except (OSError, UnicodeError, yaml.YAMLError, RecursionError) as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" at line {mark.line + 1}" if mark else ""
        raise ConfigError(f"Cannot read YAML configuration{where}") from None
