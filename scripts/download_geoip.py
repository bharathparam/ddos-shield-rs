"""
Script to download and process a free GeoIP CSV database.
Uses the DB-IP Country database (free, no account required).
Run once: python scripts/download_geoip.py
"""
import csv
import gzip
import io
import os
import ssl
import struct
import ipaddress
import urllib.request

DATA_DIR = os.path.join(os.path.dirname(__file__), "..", "data")
OUTPUT_FILE = os.path.join(DATA_DIR, "geoip_country.csv")

# Primary: DB-IP free, public domain CSV (no account)
DB_IP_URL = "https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv.gz"
# Fallback: ipinfo.io free country DB
FALLBACK_URL = "https://raw.githubusercontent.com/sapics/ip-location-db/main/geo-whois-asn-country/geo-whois-asn-country-ipv4.csv.gz"

def _get_ssl_context():
    """Get SSL context that works on macOS without Python-cert-fix installed."""
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except ImportError:
        pass
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx

def ip_to_int(ip: str) -> int:
    packed = ipaddress.IPv4Address(ip).packed
    return struct.unpack("!I", packed)[0]

def download_geoip_database():
    os.makedirs(DATA_DIR, exist_ok=True)
    ctx = _get_ssl_context()
    
    # Use plain CSV (no gzip) — confirmed working
    CSV_URL = "https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv"
    
    print("Downloading GeoIP database from DB-IP (free, no account needed)...")
    try:
        with urllib.request.urlopen(CSV_URL, timeout=120, context=ctx) as response:
            raw_text = response.read().decode("utf-8")
        
        print("Download complete. Processing...")
        reader = csv.reader(raw_text.splitlines())
        rows = []
        for row in reader:
            # Format: start_ip, end_ip, country_code
            if len(row) < 3:
                continue
            try:
                start_int = ip_to_int(row[0])
                end_int = ip_to_int(row[1])
                country_code = row[2].strip().upper()
                rows.append((start_int, end_int, country_code))
            except Exception:
                continue
        
        # Write processed CSV
        with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["start_ip_int", "end_ip_int", "country_code", "country_name", "continent_code"])
            writer.writeheader()
            
            # Country name mapping (abbreviated)
            country_names = {
                "US": ("United States", "NA"), "CN": ("China", "AS"), "RU": ("Russia", "EU"),
                "DE": ("Germany", "EU"), "GB": ("United Kingdom", "EU"), "FR": ("France", "EU"),
                "JP": ("Japan", "AS"), "KR": ("South Korea", "AS"), "IN": ("India", "AS"),
                "BR": ("Brazil", "SA"), "AU": ("Australia", "OC"), "CA": ("Canada", "NA"),
                "IT": ("Italy", "EU"), "NL": ("Netherlands", "EU"), "SG": ("Singapore", "AS"),
                "KP": ("North Korea", "AS"), "IR": ("Iran", "AS"), "NG": ("Nigeria", "AF"),
                "UA": ("Ukraine", "EU"), "VN": ("Vietnam", "AS"), "ID": ("Indonesia", "AS"),
                "TH": ("Thailand", "AS"), "BD": ("Bangladesh", "AS"), "PK": ("Pakistan", "AS"),
                "EG": ("Egypt", "AF"), "MA": ("Morocco", "AF"), "TR": ("Turkey", "AS"),
                "PL": ("Poland", "EU"), "AR": ("Argentina", "SA"), "MX": ("Mexico", "NA"),
                "ES": ("Spain", "EU"), "SE": ("Sweden", "EU"), "CH": ("Switzerland", "EU"),
                "HK": ("Hong Kong", "AS"), "TW": ("Taiwan", "AS"), "ZA": ("South Africa", "AF"),
            }
            
            for start_int, end_int, country_code in rows:
                country_name, continent = country_names.get(country_code, (country_code, ""))
                writer.writerow({
                    "start_ip_int": start_int,
                    "end_ip_int": end_int,
                    "country_code": country_code,
                    "country_name": country_name,
                    "continent_code": continent,
                })
        
        print(f"✅ GeoIP database saved: {OUTPUT_FILE} ({len(rows):,} IP ranges)")
    
    except Exception as e:
        print(f"❌ Download failed: {e}")
        print("Creating minimal fallback database...")
        _create_minimal_fallback()



def _create_minimal_fallback():
    """Create a minimal fallback with well-known IP ranges."""
    os.makedirs(DATA_DIR, exist_ok=True)
    rows = [
        # Well-known ranges (illustrative)
        (167772160, 184549375, "US", "United States", "NA"),   # 10.0.0.0/8 private (example)
        (3221225472, 3221225727, "US", "United States", "NA"), # 192.0.0.0/24
    ]
    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["start_ip_int", "end_ip_int", "country_code", "country_name", "continent_code"])
        writer.writeheader()
        for row in rows:
            writer.writerow({
                "start_ip_int": row[0], "end_ip_int": row[1],
                "country_code": row[2], "country_name": row[3], "continent_code": row[4]
            })
    print(f"Minimal fallback created at {OUTPUT_FILE}")


if __name__ == "__main__":
    download_geoip_database()
