import requests

API_ENDPOINTS = {
    "Google Safe Browsing": "https://safebrowsing.googleapis.com/v4/threatMatches:find",
    "URLScan": "https://urlscan.io/api/v1/scan/",
    "VirusTotal": "https://www.virustotal.com/vtapi/v2/url/report",
    "OpenPhish": "https://openphish.com/feed.txt",
    "Local Blacklist": "path_to_local_blacklist_file"
}

# Function to check API status

def check_api_status(api_name, endpoint, params=None):
    try:
        response = requests.get(endpoint, params=params)
        response.raise_for_status()  # Raise an error for bad responses
        return api_name, "OK", None
    except requests.exceptions.HTTPError as http_err:
        return api_name, "Failure", str(http_err)
    except requests.exceptions.RequestException as req_err:
        return api_name, "Failure", str(req_err)

# Testing the APIs

def test_apis():
    results = []
    for api_name, endpoint in API_ENDPOINTS.items():
        if api_name == "Local Blacklist":
            # Add logic to check local blacklist
            results.append((api_name, "Local Check skipped", None))
        else:
            status, message, error = check_api_status(api_name, endpoint)
            if error:
                message += f' (Error: {error})'
            results.append((status, message))
    return results

# Report results
if __name__ == '__main__':
    results = test_apis()
    for result in results:
        print(f'{result[0]}: {result[1]}')