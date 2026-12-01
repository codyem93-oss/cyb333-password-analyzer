import hashlib
import requests

def check_breach(password: str) -> int:
    """Checks if a password has been leaked via HaveIBeenPwned API."""
    sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]
    
    url = f"https://pwnedpasswords.com{prefix}"
    try:
        response = requests.get(url, timeout=5)
        if response.status_code != 200:
            return 0
        
        hashes = (line.split(':') for line in response.text.splitlines())
        for match_suffix, count in hashes:
            if match_suffix == suffix:
                return int(count)
        return 0
    except requests.exceptions.RequestException:
        return 0
