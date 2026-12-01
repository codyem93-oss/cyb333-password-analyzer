import sys
import getpass
from strength_checker import check_strength
from breach_lookup import check_breach

def display_results(password: str, strength: dict, breach_count: int):
    print("\n" + "="*50)
    print("        PASSWORD SECURITY ASSESSMENT REPORT        ")
    print("="*50)
    
    print("\n THREAT INTELLIGENCE (HaveIBeenPwned API)")
    print("-" * 44)
    if breach_count > 0:
        print(f"❌ CRITICAL WARNING: Found in known data breaches!")
        print(f"👉 Compromised count: {breach_count:,} times.")
    else:
        print("✅ Safe: This password was not found in data breaches.")

    print("\n LOCAL COMPLEXITY & POLICY EVALUATION")
    print("-" * 44)
    print(f"• Character Length: {strength['length']} characters")
    print("✅ Policy Status: Pass" if strength['policy_compliant'] else "❌ Policy Status: Fail")
    if not strength['policy_compliant']:
        for rule in strength['failed_rules']:
            print(f"     - {rule}")

    print("\n CONTEXTUAL STRENGTH (zxcvbn)")
    print("-" * 44)
    score_labels = ["Very Weak 🔴", "Weak 🟠", "Fair 🟡", "Strong 🟢", "Excellent 🔥"]
    print(f"• Score: {score_labels[strength['industry_score_0_to_4']]}")
    print(f"• Warning: {strength['warning']}")
    
    print("\n" + "="*50 + "\n")

def main():
    print("==================================================")
    print("     CYB333 Password Security Analyzer CLI       ")
    print("==================================================")
    
    try:
        while True:
            # Fallback to input if getpass has environment stream issues
            try:
                password = getpass.getpass("Enter a password to test (or Ctrl+C to exit): ", stream=sys.stdout).strip()
            except Exception:
                password = input("Enter a password to test (or Ctrl+C to exit): ").strip()
                
            if not password:
                continue
                
            print("\n🔬 Analyzing safely...")
            strength_results = check_strength(password)
            breach_count = check_breach(password)
            display_results(password, strength_results, breach_count)
            
    except KeyboardInterrupt:
        print("\n\n👋 Exiting Analyzer. Stay secure!")
        sys.exit(0)

if __name__ == "__main__":
    main()
