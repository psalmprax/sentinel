"""
Territorial Device Mapping & Geographic Intelligence
Provides impossible travel detection, device territory profiling,
regional fraud heatmaps, and cross-border transaction analysis.
"""
import logging
import math
from typing import Any, Dict, List, Optional, Tuple
from datetime import datetime, timezone
from sqlmodel import SQLModel, Field, Session, select

logger = logging.getLogger("sentinel.geo_intelligence")


# ════════════════════════════════════════════════════════════════
# Models
# ════════════════════════════════════════════════════════════════

class DeviceTerritoryProfile(SQLModel, table=True):
    """
    Tracks the geographic 'home zone' of each unique device (IMEI/fingerprint).
    Used to detect anomalous location shifts that indicate device theft or SIM cloning.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    device_id: str = Field(index=True)  # IMEI or device fingerprint
    account_id: str = Field(index=True)

    # Primary territory (most frequent location)
    home_city: Optional[str] = None
    home_state: Optional[str] = None
    home_country: str = "NG"

    # Geographic bounds (bounding box of normal activity)
    min_latitude: Optional[float] = None
    max_latitude: Optional[float] = None
    min_longitude: Optional[float] = None
    max_longitude: Optional[float] = None

    # Activity tracking
    total_transactions: int = 0
    unique_locations: int = 0
    unique_ips: int = 0
    last_known_latitude: Optional[float] = None
    last_known_longitude: Optional[float] = None
    last_known_city: Optional[str] = None
    last_transaction_time: Optional[str] = None

    # Risk indicators
    cross_border_count: int = 0
    impossible_travel_count: int = 0
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

class GeoTransaction(SQLModel, table=True):
    """
    Enriched transaction with resolved geographic coordinates.
    Stored for historical territorial analysis.
    """
    id: Optional[int] = Field(default=None, primary_key=True)
    transaction_id: str = Field(index=True)
    device_id: Optional[str] = None
    account_id: str = Field(index=True)
    ip_address: Optional[str] = None

    # Resolved coordinates
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    city: Optional[str] = None
    state: Optional[str] = None
    country: str = "NG"

    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    tenant_id: Optional[str] = Field(default=None, index=True, max_length=64)

# ════════════════════════════════════════════════════════════════
# Nigerian City Coordinate Database (Mock GeoIP)
# In production: use MaxMind GeoIP2 or ip-api.com
# ════════════════════════════════════════════════════════════════

NIGERIAN_CITY_COORDS: Dict[str, Tuple[float, float]] = {
    # Format: "city_name": (latitude, longitude)
    "lagos": (6.5244, 3.3792),
    "abuja": (9.0579, 7.4951),
    "kano": (12.0022, 8.5920),
    "ibadan": (7.3776, 3.9470),
    "port harcourt": (4.8156, 7.0498),
    "benin city": (6.3350, 5.6037),
    "kaduna": (10.5105, 7.4165),
    "enugu": (6.4584, 7.5464),
    "calabar": (4.9757, 8.3417),
    "warri": (5.5168, 5.7502),
    "owerri": (5.4836, 7.0332),
    "uyo": (5.0377, 7.9128),
    "jos": (9.8965, 8.8583),
    "maiduguri": (11.8311, 13.1510),
    "abeokuta": (7.1475, 3.3619),
    "ilorin": (8.4799, 4.5418),
    "onitsha": (6.1667, 6.7833),
    "sokoto": (13.0059, 5.2476),
    "akure": (7.2571, 5.2058),
    "bauchi": (10.3158, 9.8442),
    # International (for cross-border detection)
    "london": (51.5074, -0.1278),
    "new york": (40.7128, -74.0060),
    "dubai": (25.2048, 55.2708),
    "johannesburg": (-26.2041, 28.0473),
    "accra": (5.6037, -0.1870),
    "nairobi": (-1.2921, 36.8219),
}

# Regional risk scores (Nigerian states with historically higher fraud rates)
STATE_RISK_SCORES: Dict[str, float] = {
    "lagos": 5.0,       # High volume, proportionally higher fraud
    "rivers": 4.0,      # Oil money fraud
    "ogun": 3.0,
    "oyo": 3.0,
    "anambra": 3.5,
    "delta": 3.5,
    "edo": 4.0,         # Known for romance/advance fee fraud
    "abuja fct": 4.5,   # Government impersonation fraud
    "kano": 2.5,
    "kaduna": 2.5,
    # International high-risk jurisdictions
    "unknown_international": 8.0,
}


# ════════════════════════════════════════════════════════════════
# Core Geo Intelligence Service
# ════════════════════════════════════════════════════════════════

class GeoIntelligenceService:
    """
    Territorial analysis engine providing:
    1. Impossible travel detection
    2. Device territory profiling
    3. Regional fraud heatmap scoring
    4. Cross-border transaction mapping
    5. Geo-fencing alerts
    """

    # Maximum human travel speed (km/h) - above this = impossible travel
    MAX_TRAVEL_SPEED_KMH = 900  # Generous: fastest commercial flight

    def haversine_distance_km(self, lat1: float, lon1: float, lat2: float, lon2: float) -> float:
        """Calculate the great-circle distance between two points on Earth."""
        R = 6371  # Earth radius in km
        dlat = math.radians(lat2 - lat1)
        dlon = math.radians(lon2 - lon1)
        a = (math.sin(dlat / 2) ** 2 +
             math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) *
             math.sin(dlon / 2) ** 2)
        c = 2 * math.asin(math.sqrt(a))
        return R * c

    def resolve_location_to_coords(self, location: str) -> Optional[Tuple[float, float]]:
        """
        Resolves a location string to coordinates.
        Uses the reference table of Nigerian cities; unknown locations
        resolve to None rather than a fabricated point.
        """
        if not location:
            return None
        normalized = location.lower().strip()
        return NIGERIAN_CITY_COORDS.get(normalized)

    def resolve_ip_to_coords(self, ip_address: str) -> Optional[Tuple[float, float]]:
        """
        Resolves an IP address to geographic coordinates using the configured
        MaxMind GeoLite2 database (GEOIP_DB_PATH). Returns None when the
        database is not configured or the IP is not resolvable — never a
        guessed location.
        """
        if not ip_address:
            return None

        reader = self._get_geoip_reader()
        if reader is None:
            logger.warning("[GEO] No GeoIP database configured; cannot resolve IP %s", ip_address)
            return None

        try:
            city_record = reader.get(ip_address)
        except Exception as exc:
            logger.error("[GEO] GeoIP lookup failed for %s: %s", ip_address, exc)
            return None

        if not city_record:
            return None
        location = city_record.get("location") or {}
        lat = location.get("latitude")
        lon = location.get("longitude")
        if lat is None or lon is None:
            return None
        return (float(lat), float(lon))

    def _get_geoip_reader(self):
        """Lazily load and cache the MaxMind GeoLite2 reader."""
        import os
        db_path = os.getenv("GEOIP_DB_PATH", "").strip()
        if not db_path:
            return None
        reader = getattr(self, "_geoip_reader", None)
        if reader is not None:
            return reader
        try:
            import maxminddb
            reader = maxminddb.open_database(db_path)
            self._geoip_reader = reader
            logger.info("[GEO] Loaded GeoIP database from %s", db_path)
        except ImportError:
            logger.error("[GEO] maxminddb package required for GeoIP lookups (pip install maxminddb)")
            return None
        except Exception as exc:
            logger.error("[GEO] Failed to open GeoIP database %s: %s", db_path, exc)
            return None
        return reader

    # ──────────────────── Impossible Travel Detection ────────────────────

    def detect_impossible_travel(
        self,
        current_lat: float,
        current_lon: float,
        current_time: datetime,
        last_lat: float,
        last_lon: float,
        last_time: datetime
    ) -> dict:
        """
        Detects if a device has moved faster than physically possible.
        E.g., Lagos at 14:00 → Kano at 14:05 (905km in 5 minutes = 10,860 km/h)
        """
        distance_km = self.haversine_distance_km(last_lat, last_lon, current_lat, current_lon)
        time_diff_hours = max((current_time - last_time).total_seconds() / 3600, 0.001)
        speed_kmh = distance_km / time_diff_hours

        is_impossible = speed_kmh > self.MAX_TRAVEL_SPEED_KMH and distance_km > 50

        result = {
            "distance_km": round(distance_km, 2),
            "time_diff_hours": round(time_diff_hours, 4),
            "implied_speed_kmh": round(speed_kmh, 2),
            "max_allowed_speed_kmh": self.MAX_TRAVEL_SPEED_KMH,
            "is_impossible_travel": is_impossible,
            "risk_boost": 0,
            "flags": []
        }

        if is_impossible:
            result["risk_boost"] = 35
            result["flags"].append("IMPOSSIBLE_TRAVEL")
            logger.critical(
                f"[GEO] IMPOSSIBLE TRAVEL: {distance_km:.0f}km in {time_diff_hours:.2f}h "
                f"= {speed_kmh:.0f}km/h (Max: {self.MAX_TRAVEL_SPEED_KMH}km/h)"
            )
        elif distance_km > 200 and time_diff_hours < 2:
            result["risk_boost"] = 15
            result["flags"].append("RAPID_GEO_SHIFT")
            logger.warning(f"[GEO] Rapid geo shift: {distance_km:.0f}km in {time_diff_hours:.2f}h")

        return result

    # ──────────────────── Device Territory Profiling ────────────────────

    def update_device_territory(
        self,
        session: Session,
        device_id: str,
        account_id: str,
        latitude: float,
        longitude: float,
        city: Optional[str] = None,
        country: str = "NG"
    ) -> DeviceTerritoryProfile:
        """
        Updates the geographic home zone of a device based on transaction activity.
        Expands the bounding box as the device is used in new locations.
        """
        statement = select(DeviceTerritoryProfile).where(
            DeviceTerritoryProfile.device_id == device_id,
            DeviceTerritoryProfile.account_id == account_id
        )
        profile = session.exec(statement).first()

        if not profile:
            profile = DeviceTerritoryProfile(
                device_id=device_id,
                account_id=account_id,
                home_city=city,
                home_country=country,
                min_latitude=latitude,
                max_latitude=latitude,
                min_longitude=longitude,
                max_longitude=longitude,
            )

        # Expand bounding box
        if profile.min_latitude is not None:
            profile.min_latitude = min(profile.min_latitude, latitude)
            profile.max_latitude = max(profile.max_latitude, latitude)
            profile.min_longitude = min(profile.min_longitude, longitude)
            profile.max_longitude = max(profile.max_longitude, longitude)

        profile.total_transactions += 1
        profile.last_known_latitude = latitude
        profile.last_known_longitude = longitude
        profile.last_known_city = city
        profile.last_transaction_time = datetime.now(timezone.utc).isoformat()

        # Detect cross-border
        if country != "NG":
            profile.cross_border_count += 1

        session.add(profile)
        session.commit()

        return profile

    def check_territory_anomaly(
        self,
        profile: DeviceTerritoryProfile,
        current_lat: float,
        current_lon: float
    ) -> dict:
        """
        Checks if a transaction is outside the device's established territory.
        """
        flags = []
        risk_boost = 0

        if profile.min_latitude is not None and profile.total_transactions > 5:
            # Calculate distance from the center of the home zone
            center_lat = (profile.min_latitude + profile.max_latitude) / 2
            center_lon = (profile.min_longitude + profile.max_longitude) / 2
            distance_from_home = self.haversine_distance_km(
                center_lat, center_lon, current_lat, current_lon
            )

            # Calculate home zone radius
            home_radius = self.haversine_distance_km(
                profile.min_latitude, profile.min_longitude,
                profile.max_latitude, profile.max_longitude
            ) / 2 + 50  # 50km buffer

            if distance_from_home > home_radius * 3:
                flags.append("FAR_OUTSIDE_HOME_TERRITORY")
                risk_boost = 25
                logger.warning(
                    f"[GEO] Device {profile.device_id} is {distance_from_home:.0f}km "
                    f"from home zone (radius: {home_radius:.0f}km)"
                )
            elif distance_from_home > home_radius * 1.5:
                flags.append("OUTSIDE_HOME_TERRITORY")
                risk_boost = 10

        return {
            "flags": flags,
            "risk_boost": risk_boost,
            "device_home_city": profile.home_city,
            "total_device_history": profile.total_transactions,
            "cross_border_count": profile.cross_border_count
        }

    # ──────────────────── Regional Fraud Heatmap ────────────────────

    def get_regional_risk_score(self, state: Optional[str] = None, country: str = "NG") -> dict:
        """
        Returns a risk boost based on the geographic region's historical fraud rate.
        """
        risk_boost = 0
        flags = []

        if country != "NG":
            risk_boost = STATE_RISK_SCORES.get("unknown_international", 8.0)
            flags.append("INTERNATIONAL_TRANSACTION")
        elif state:
            risk_boost = STATE_RISK_SCORES.get(state.lower(), 2.0)

        if risk_boost >= 5.0:
            flags.append("HIGH_RISK_REGION")

        return {
            "region": state or country,
            "regional_risk_boost": risk_boost,
            "flags": flags
        }

    # ──────────────────── Full Geo Analysis Pipeline ────────────────────

    @staticmethod
    def _parse_time(timestamp: Optional[str]) -> datetime:
        """The transaction's own time (UTC). Accepts a trailing Z; naive times are taken as UTC."""
        if timestamp:
            try:
                parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
                return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return datetime.now(timezone.utc)

    def _locate(self, location: Optional[str], ip_address: Optional[str]):
        """(lat, lon, city, country) or None. Country is only claimed when it is known."""
        city = location.lower().strip() if location else None
        coords = self.resolve_location_to_coords(location) if location else None
        if coords:
            return coords[0], coords[1], city, "NG"
        coords = self.resolve_ip_to_coords(ip_address) if ip_address else None
        if coords:
            return coords[0], coords[1], city or "unknown", None
        return None

    def _profile(self, session: Session, device_id: str, account_id: str) -> Optional[DeviceTerritoryProfile]:
        return session.exec(select(DeviceTerritoryProfile).where(
            DeviceTerritoryProfile.device_id == device_id,
            DeviceTerritoryProfile.account_id == account_id)).first()

    def analyze_transaction_geography(
        self,
        session: Session,
        transaction_id: str,
        account_id: str,
        device_id: Optional[str],
        ip_address: Optional[str],
        location: Optional[str],
        timestamp: str
    ) -> dict:
        """Read-only geographic analysis of one transaction against the device's history.

        Nothing is written: scoring is also used for backtests, shadow rules, explanations and
        bulk jobs, which must not change history. The live path records the observation
        afterwards with ``record_transaction_geography``.

        Impossible travel compares this transaction with the device's *previous* position and
        time; the territory check uses the home zone as it stood before this transaction.
        """
        located = self._locate(location, ip_address)
        if not located:
            return {"risk_boost": 0, "flags": [], "details": "No geographic data available"}
        current_lat, current_lon, city, country = located
        current_time = self._parse_time(timestamp)

        total_risk_boost = 0
        all_flags: List[str] = []
        analysis_details: Dict[str, Any] = {}

        profile = self._profile(session, device_id, account_id) if device_id else None
        if profile is not None:
            if profile.last_known_latitude is not None and profile.last_transaction_time:
                last_time = self._parse_time(profile.last_transaction_time)
                if current_time > last_time:
                    travel_result = self.detect_impossible_travel(
                        current_lat, current_lon, current_time,
                        profile.last_known_latitude, profile.last_known_longitude, last_time)
                    total_risk_boost += travel_result["risk_boost"]
                    all_flags.extend(travel_result["flags"])
                    analysis_details["impossible_travel"] = travel_result
            territory_result = self.check_territory_anomaly(profile, current_lat, current_lon)
            total_risk_boost += territory_result["risk_boost"]
            all_flags.extend(territory_result["flags"])
            analysis_details["territory"] = territory_result

        # Regional heatmap: a fixed prior (every Lagos customer would gain points for living in
        # Lagos), not an observation about this customer, so it only scores with experimental
        # modules on. Impossible travel and device territory are observed behaviour and always count.
        if country:
            regional_result = self.get_regional_risk_score(state=city, country=country)
            analysis_details["regional"] = regional_result
            from .experimental import experimental_enabled

            if experimental_enabled():
                total_risk_boost += regional_result["regional_risk_boost"]
                all_flags.extend(regional_result["flags"])

        return {
            "risk_boost": min(total_risk_boost, 50),  # Cap at 50
            "flags": all_flags,
            "coordinates": {"lat": current_lat, "lon": current_lon},
            "resolved_city": city,
            "details": analysis_details,
        }

    def record_transaction_geography(
        self,
        session: Session,
        transaction_id: str,
        account_id: str,
        device_id: Optional[str],
        ip_address: Optional[str],
        location: Optional[str],
        timestamp: str,
    ) -> bool:
        """Record a scored transaction's position and extend the device's home zone (live path only)."""
        located = self._locate(location, ip_address)
        if not located:
            return False
        lat, lon, city, country = located
        when = self._parse_time(timestamp)
        session.add(GeoTransaction(transaction_id=transaction_id, device_id=device_id, account_id=account_id,
                                   ip_address=ip_address, latitude=lat, longitude=lon, city=city,
                                   country=country or "UNKNOWN"))
        if device_id:
            profile = self._profile(session, device_id, account_id)
            if profile is None:
                profile = DeviceTerritoryProfile(device_id=device_id, account_id=account_id, home_city=city,
                                                 home_country=country or "UNKNOWN", min_latitude=lat,
                                                 max_latitude=lat, min_longitude=lon, max_longitude=lon)
            profile.min_latitude = min(profile.min_latitude, lat) if profile.min_latitude is not None else lat
            profile.max_latitude = max(profile.max_latitude, lat) if profile.max_latitude is not None else lat
            profile.min_longitude = min(profile.min_longitude, lon) if profile.min_longitude is not None else lon
            profile.max_longitude = max(profile.max_longitude, lon) if profile.max_longitude is not None else lon
            profile.total_transactions = (profile.total_transactions or 0) + 1
            # Keep the latest position only: an out-of-order (older) event must not move it back.
            last = self._parse_time(profile.last_transaction_time) if profile.last_transaction_time else None
            if last is None or when >= last:
                profile.last_known_latitude, profile.last_known_longitude = lat, lon
                profile.last_known_city = city
                profile.last_transaction_time = when.isoformat()
            if country and country != "NG":
                profile.cross_border_count = (profile.cross_border_count or 0) + 1
            session.add(profile)
        session.commit()
        return True


# Singleton
geo_service = GeoIntelligenceService()
