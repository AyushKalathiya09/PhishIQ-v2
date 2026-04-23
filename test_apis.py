import requests
from ml_model import check_url

# List of APIs to test
apis = {
    "Google Safe Browsing": "https://safebrowsing.googleapis.com/v4/threatMatches:find",
    "URLScan.io": "https://urlscan.io/api/v1/scan/",
    "VirusTotal": "https://www.virustotal.com/api/v3/urls",
    "OpenPhish": "https://openphish.com/"
    # Local Blacklist would be a custom check
}

# Function to test APIs

def test_api(api_name, api_url):
    try:
        response = requests.get(api_url)
        if response.status_code == 200:
            return f"{api_name} is working."
        else:
            return f"{api_name} returned status code: {response.status_code}"
    except Exception as e:
        return f"{api_name} has an issue: {str(e)}"

# Testing Local Blacklist (assumed as a local function check)
# This function would depend on the specific implementation in ml_model.py
local_blacklist_result = check_url('http://example.com')  # Replace 'http://example.com' with the actual test URL

# Output results
results = []
for api_name, api_url in apis.items():
    results.append(test_api(api_name, api_url))
results.append(f"Local Blacklist check: {local_blacklist_result}")

# Print Results
for result in results:
    print(result)
