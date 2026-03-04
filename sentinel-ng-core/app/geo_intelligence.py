"""
Territorial Device Mapping & Geographic Intelligence
Provides impossible travel detection, device territory profiling,
regional fraud heatmaps, and cross-border transaction analysis.
"""
import logging
import math
from typing import Optional, List, Dict, Tuple
from datetime import datetime, timedelta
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

    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())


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
        In production: use MaxMind GeoIP2 or Google Maps Geocoding API.
        """
        if not location:
            return None
        normalized = location.lower().strip()
        return NIGERIAN_CITY_COORDS.get(normalized)

    def resolve_ip_to_coords(self, ip_address: str) -> Optional[Tuple[float, float]]:
        """
        Resolves an IP address to geographic coordinates.
        Mock implementation - in production: use MaxMind GeoIP2 database.
        """
        if not ip_address:
            return None

        # Mock: hash IP to deterministically assign a Nigerian city
        ip_hash = sum(int(octet) for octet in ip_address.split('.') if octet.isdigit())
        cities = list(NIGERIAN_CITY_COORDS.keys())
        # Only pick Nigerian cities (first 20)
        ng_cities = cities[:20]
        assigned_city = ng_cities[ip_hash % len(ng_cities)]
        return NIGERIAN_CITY_COORDS[assigned_city]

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
        profile.last_transaction_time = datetime.utcnow().isoformat()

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
        """
        Complete geographic analysis pipeline for a single transaction.
        Returns aggregated risk boosts and flags.
        """
        total_risk_boost = 0
        all_flags = []
        analysis_details = {}

        # 1. Resolve coordinates
        coords = self.resolve_location_to_coords(location)
        if not coords and ip_address:
            coords = self.resolve_ip_to_coords(ip_address)

        if not coords:
            return {"risk_boost": 0, "flags": [], "details": "No geographic data available"}

        current_lat, current_lon = coords
        city = location.lower().strip() if location else "unknown"
        current_time = datetime.fromisoformat(timestamp) if timestamp else datetime.utcnow()

        # 2. Store geo transaction
        geo_txn = GeoTransaction(
            transaction_id=transaction_id,
            device_id=device_id,
            account_id=account_id,
            ip_address=ip_address,
            latitude=current_lat,
            longitude=current_lon,
            city=city,
            country="NG" if city in list(NIGERIAN_CITY_COORDS.keys())[:20] else "INTL"
        )
        session.add(geo_txn)

        # 3. Device Territory Analysis
        if device_id:
            profile = self.update_device_territory(
                session, device_id, account_id,
                current_lat, current_lon, city
            )

            # Check impossible travel
            if profile.last_known_latitude and profile.last_transaction_time:
                last_time = datetime.fromisoformat(profile.last_transaction_time)
                travel_result = self.detect_impossible_travel(
                    current_lat, current_lon, current_time,
                    profile.last_known_latitude, profile.last_known_longitude,
                    last_time
                )
                total_risk_boost += travel_result["risk_boost"]
                all_flags.extend(travel_result["flags"])
                analysis_details["impossible_travel"] = travel_result

            # Check territory anomaly
            territory_result = self.check_territory_anomaly(profile, current_lat, current_lon)
            total_risk_boost += territory_result["risk_boost"]
            all_flags.extend(territory_result["flags"])
            analysis_details["territory"] = territory_result

        # 4. Regional Risk Heatmap
        country = "NG" if city in list(NIGERIAN_CITY_COORDS.keys())[:20] else "INTL"
        regional_result = self.get_regional_risk_score(state=city, country=country)
        total_risk_boost += regional_result["regional_risk_boost"]
        all_flags.extend(regional_result["flags"])
        analysis_details["regional"] = regional_result

        session.commit()

        return {
            "risk_boost": min(total_risk_boost, 50),  # Cap at 50
            "flags": all_flags,
            "coordinates": {"lat": current_lat, "lon": current_lon},
            "resolved_city": city,
            "details": analysis_details
        }


# Singleton
geo_service = GeoIntelligenceService()
