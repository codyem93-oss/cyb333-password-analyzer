import hashlib
import requests

def check_breach(password: str) -> int:
    """
    Checks if a password has been leaked via HaveIBeenPwned API.
    Employs a k-Anonymity privacy model to query the database securely.
    """
    # Generate local SHA-1 Hash from password string
    sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_hash[:5]   # First 5 characters sent across the web
    suffix = sha1_hash[5:]   # Remaining hash monitored locally
    
    url = f"https://pwnedpasswords.com{prefix}"
    try:
        # Dispatch network request to Threat Intelligence server
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            return 0
        
        # Parse API text payload (Format: SUFFIX:COMPROMISE_COUNT)
        hashes = (line.split(':') for line in response.text.splitlines())
        for match_suffix, count in hashes:
            if match_suffix == suffix:
                return int(count) # Match found in credential breach dump
                
        return 0 # Safe password variant
    except requests.exceptions.RequestException:
        return 0 # Network error fallback handling
