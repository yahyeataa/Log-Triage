"""Configuration loading and frozen Settings model for logtriage."""

from __future__ import annotations

import ipaddress
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from types import MappingProxyType
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / "config" / "settings.yaml"


class ConfigError(Exception):
    """Raised when configuration loading or validation fails."""


@dataclass(frozen=True)
class TextPattern:
    """Named regex pattern configuration for raw text log parsing."""

    name: str
    pattern: str


@dataclass(frozen=True)
class BusinessHours:
    """Business hours window and timezone used for off-hours analysis."""

    start_hour: int = 8
    end_hour: int = 18
    timezone: str = "UTC"
    weekend_days: tuple[int, ...] = (5, 6)

    def __post_init__(self) -> None:
        if not (0 <= self.start_hour < self.end_hour <= 24):
            raise ConfigError(
                f"Invalid business hours {self.start_hour}..{self.end_hour}: "
                "must satisfy 0 <= start_hour < end_hour <= 24"
            )
        try:
            ZoneInfo(self.timezone)
        except ZoneInfoNotFoundError as exc:
            raise ConfigError(f"Unknown business_hours timezone: {self.timezone!r}") from exc

        days = tuple(int(day) for day in self.weekend_days)
        for day in days:
            if not (0 <= day <= 6):
                raise ConfigError(f"Invalid weekend weekday index: {day}")
        object.__setattr__(self, "weekend_days", days)


def _freeze_aliases(raw_aliases: Mapping[str, object]) -> Mapping[str, tuple[str, ...]]:
    frozen: dict[str, tuple[str, ...]] = {}
    for canonical, aliases in raw_aliases.items():
        if not isinstance(aliases, (list, tuple)):
            raise ConfigError(f"field_aliases.{canonical} must be a list of strings")
        frozen[str(canonical).strip().lower()] = tuple(
            str(alias).strip().lower() for alias in aliases if str(alias).strip()
        )
    return MappingProxyType(frozen)


def _freeze_str_map(raw_map: Mapping[str, object], section: str) -> Mapping[str, str]:
    if not isinstance(raw_map, Mapping):
        raise ConfigError(f"{section} must be a mapping")
    frozen = {
        str(k).strip().lower(): str(v).strip().lower()
        for k, v in raw_map.items()
        if str(k).strip()
    }
    return MappingProxyType(frozen)


def _parse_networks(raw_ranges: object) -> tuple[IPNetwork, ...]:
    if not isinstance(raw_ranges, (list, tuple)):
        raise ConfigError("internal_ranges must be a list of CIDR strings")
    networks: list[IPNetwork] = []
    for item in raw_ranges:
        try:
            networks.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError as exc:
            raise ConfigError(f"Invalid CIDR range {item!r}: {exc}") from exc
    return tuple(networks)


@dataclass(frozen=True)
class Settings:
    """Immutable application settings loaded from YAML."""

    business_hours: BusinessHours = field(default_factory=BusinessHours)
    default_timezone: str = "UTC"
    internal_ranges: tuple[IPNetwork, ...] = field(default_factory=tuple)
    field_aliases: Mapping[str, tuple[str, ...]] = field(
        default_factory=lambda: MappingProxyType({})
    )
    status_map: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    action_map: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    timestamp_formats: tuple[str, ...] = ("%Y-%m-%d %H:%M:%S",)
    text_patterns: tuple[TextPattern, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        try:
            ZoneInfo(self.default_timezone)
        except ZoneInfoNotFoundError as exc:
            raise ConfigError(f"Unknown default_timezone: {self.default_timezone!r}") from exc

        if not isinstance(self.field_aliases, MappingProxyType):
            object.__setattr__(self, "field_aliases", _freeze_aliases(self.field_aliases))
        if not isinstance(self.status_map, MappingProxyType):
            object.__setattr__(self, "status_map", _freeze_str_map(self.status_map, "status_map"))
        if not isinstance(self.action_map, MappingProxyType):
            object.__setattr__(self, "action_map", _freeze_str_map(self.action_map, "action_map"))
        object.__setattr__(self, "timestamp_formats", tuple(self.timestamp_formats))
        object.__setattr__(self, "text_patterns", tuple(self.text_patterns))


def load_settings(path: Path | None = None) -> Settings:
    """Load and validate frozen Settings from a YAML file using yaml.safe_load."""
    config_path = DEFAULT_CONFIG_PATH if path is None else Path(path)
    try:
        raw_text = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError(f"Unable to read config file {config_path}: {exc}") from exc

    try:
        data = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, Mapping):
        raise ConfigError(f"Config root in {config_path} must be a YAML mapping")

    bh_raw = data.get("business_hours", {})
    if not isinstance(bh_raw, Mapping):
        raise ConfigError("business_hours must be a mapping")
    business_hours = BusinessHours(
        start_hour=int(bh_raw.get("start_hour", 8)),
        end_hour=int(bh_raw.get("end_hour", 18)),
        timezone=str(bh_raw.get("timezone", "UTC")),
        weekend_days=tuple(bh_raw.get("weekend_days", (5, 6))),
    )

    default_timezone = str(data.get("default_timezone", "UTC"))
    internal_ranges = _parse_networks(data.get("internal_ranges", []))

    aliases_raw = data.get("field_aliases", {})
    if not isinstance(aliases_raw, Mapping):
        raise ConfigError("field_aliases must be a mapping")
    field_aliases = _freeze_aliases(aliases_raw)

    status_map = _freeze_str_map(data.get("status_map", {}), "status_map")
    action_map = _freeze_str_map(data.get("action_map", {}), "action_map")

    formats_raw = data.get("timestamp_formats", ["%Y-%m-%d %H:%M:%S"])
    if not isinstance(formats_raw, (list, tuple)) or not formats_raw:
        raise ConfigError("timestamp_formats must be a non-empty list of format strings")
    timestamp_formats = tuple(str(fmt) for fmt in formats_raw)

    patterns_raw = data.get("text_patterns", [])
    if not isinstance(patterns_raw, (list, tuple)):
        raise ConfigError("text_patterns must be a list of pattern mappings")
    text_patterns: list[TextPattern] = []
    for entry in patterns_raw:
        if not isinstance(entry, Mapping) or "name" not in entry or "pattern" not in entry:
            raise ConfigError("Each text_patterns entry must include 'name' and 'pattern'")
        text_patterns.append(
            TextPattern(name=str(entry["name"]), pattern=str(entry["pattern"]))
        )

    return Settings(
        business_hours=business_hours,
        default_timezone=default_timezone,
        internal_ranges=internal_ranges,
        field_aliases=field_aliases,
        status_map=status_map,
        action_map=action_map,
        timestamp_formats=timestamp_formats,
        text_patterns=tuple(text_patterns),
    )


@lru_cache(maxsize=1)
def default_settings() -> Settings:
    """Return cached Settings loaded from config/settings.yaml."""
    return load_settings(DEFAULT_CONFIG_PATH)
