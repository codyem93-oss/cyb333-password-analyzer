import re
import zxcvbn

def check_strength(password: str) -> dict:
    """
    Performs local heuristic and dictionary analysis on an inbound password string.
    Checks structural policy metrics (length, complexity) and catches pattern vulnerabilities.
    """
    # Capture base structural dimensions using regular expressions
    length = len(password)
    has_upper = bool(re.search(r'[A-Z]', password))
    has_lower = bool(re.search(r'[a-z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[^A-Za-z0-9]', password))
    
    # Evaluate variables against academic compliance rules
    failed_rules = []
    if length < 12:
        failed_rules.append("Password should be at least 12 characters long.")
    if not has_upper:
        failed_rules.append("Missing at least one uppercase letter (A-Z).")
    if not has_lower:
        failed_rules.append("Missing at least one lowercase letter (a-z).")
    if not has_digit:
        failed_rules.append("Missing at least one numeric digit (0-9).")
    if not has_special:
        failed_rules.append("Missing at least one special character (e.g., !, @, #).")

    # Process secondary pattern tracking and entropy score using zxcvbn library
    zxcvbn_results = zxcvbn.zxcvbn(password)
    
    return {
        "length": length,
        "policy_compliant": len(failed_rules) == 0,
        "failed_rules": failed_rules,
        "industry_score_0_to_4": zxcvbn_results['score'],
        "warning": zxcvbn_results['feedback']['warning'] or "None",
        "suggestions": zxcvbn_results['feedback']['suggestions'] or ["No pattern weaknesses found."]
    }
