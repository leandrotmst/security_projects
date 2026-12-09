import platform
import getmac
import requests
import os
from dotenv import load_dotenv

load_dotenv()
token = str(os.getenv("IPINFO_TOKEN"))
if not token:
    raise RuntimeError("IPINFO_TOKEN is not set. Check your .env file.")

so = platform.system()
version = platform.release()
processor = platform.machine()
hostname = platform.node()
mac_address = getmac.get_mac_address()

print("=== System Information ===")
print(f"OS:           {so}")
print(f"Version:      {version}")
print(f"Architecture: {processor}")
print(f"Hostname:     {hostname}")
print(f"MAC Address:  {mac_address}")

ipinfo_response = requests.get(
    "https://ipinfo.io/json",
    params={"token": token},
    timeout=10
)

ipinfo_response.raise_for_status()
data = ipinfo_response.json()

print("\n=== Network & Geolocation ===")
print(f"Public IP: {data['ip']}")
print(f"ISP / Org: {data['org']}")
print(f"Location: {data['city'], data['region']}")
print(f"Coordinates: {data['loc']}")