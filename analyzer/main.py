import sys
import os
import getpass
import argparse
import csv
from strength_checker import check_strength
from breach_lookup import check_breach

def display_results(password: str, strength: dict, breach_count: int):
    """Prints an individual interactive evaluation report."""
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

def process_batch(file_path: str):
    """Audits an external text file of passwords and writes a CSV report."""
    if not os.path.exists(file_path):
        print(f"❌ Error: The file '{file_path}' does not exist.")
        return

    output_csv = "password_audit_report.csv"
    print(f"🔬 Starting batch audit on: '{file_path}'...")
    
    try:
        with open(file_path, 'r', encoding='utf-8') as f:
            # Read non-empty lines and strip whitespaces/newlines
            passwords = [line.strip() for line in f if line.strip()]

        with open(output_csv, 'w', newline='', encoding='utf-8') as csvfile:
            fieldnames = ['Password', 'Length', 'Policy_Compliant', 'Failed_Rules', 'zxcvbn_Score', 'Breach_Count']
            writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
            writer.writeheader()

            for pwd in passwords:
                strength = check_strength(pwd)
                breach_count = check_breach(pwd)
                
                writer.writerow({
                    'Password': pwd,
                    'Length': strength['length'],
                    'Policy_Compliant': "PASS" if strength['policy_compliant'] else "FAIL",
                    'Failed_Rules': " | ".join(strength['failed_rules']) if strength['failed_rules'] else "None",
                    'zxcvbn_Score': strength['industry_score_0_to_4'],
                    'Breach_Count': breach_count
                })

        print(f"✅ Batch audit complete! Structured log exported to: '{output_csv}'")
    except Exception as e:
        print(f"❌ System failure during batch processing: {e}")

def run_interactive():
    """Default runtime interactive loop."""
    print("==================================================")
    print("     CYB333 Password Security Analyzer CLI       ")
    print("==================================================")
    try:
        while True:
            try:
                password = getpass.getpass("Enter a password to test (or press Ctrl+C to exit): ", stream=sys.stdout).strip()
            except Exception:
                password = input("Enter a password to test (or press Ctrl+C to exit): ").strip()
                
            if not password:
                continue
                
            print("\n🔬 Analyzing safely...")
            strength_results = check_strength(password)
            breach_count = check_breach(password)
            display_results(password, strength_results, breach_count)
            
    except KeyboardInterrupt:
        print("\n\n👋 Exiting Analyzer. Stay secure!")
        sys.exit(0)

def main():
    parser = argparse.ArgumentParser(description="CYB333 Advanced Security Automation Analyzer Engine")
    parser.add_argument('--file', type=str, help="Absolute or relative path to a plain-text file containing passwords for batch processing.")
    args = parser.parse_args()

    if args.file:
        process_batch(args.file)
    else:
        run_interactive()

if __name__ == "__main__":
    main()
