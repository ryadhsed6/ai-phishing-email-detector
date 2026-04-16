import argparse
import json
import re
from pathlib import Path
    
PHISHING_PATTERNS = {
    "urgent_language": {
        "weight": 2,
        "patterns": [
            r"\burgent\b",
            r"\bimmediately\b",
            r"\baction required\b",
            r"\bfinal warning\b",
            r"\bverify now\b",
        ],
        "reason": "Uses urgent language to pressure the reader.",
    },
    "credential_request": {
        "weight": 3,
        "patterns": [
            r"\bpassword\b",
            r"\blogin\b",
            r"\bverify your account\b",
            r"\bconfirm your identity\b",
            r"\bsecurity check\b",
        ],
        "reason": "Asks for account credentials or identity verification.",
    },
    "financial_pressure": {
        "weight": 3,
        "patterns": [
            r"\bbank\b",
            r"\bpayment\b",
            r"\binvoice\b",
            r"\btransfer\b",
            r"\brefund\b",
        ],
        "reason": "Mentions financial activity often used in phishing scams.",
    },
    "threats_or_consequences": {
        "weight": 2,
        "patterns": [
            r"\baccount will be suspended\b",
            r"\baccess will be terminated\b",
            r"\blegal action\b",
            r"\bunauthorized activity\b",
        ],
        "reason": "Threatens consequences to create fear.",
    },
    "suspicious_link_language": {
        "weight": 2,
        "patterns": [
            r"http[s]?://",
            r"\bclick here\b",
            r"\bopen the link\b",
            r"\bupdate your details\b",
        ],
        "reason": "Contains language that pushes the user toward a link.",
    },
    "attachment_language": {
        "weight": 1,
        "patterns": [
            r"\battachment\b",
            r"\battached file\b",
            r"\bdownload\b",
            r"\bopen the document\b",
        ],
        "reason": "Encourages opening a file or download.",
    },
}


def analyze_email(text):
    normalized_text = text.lower()
    findings = []
    score = 0

    for category, details in PHISHING_PATTERNS.items():
        matches = []

        for pattern in details["patterns"]:
            found = re.findall(pattern, normalized_text)
            if found:
                matches.extend(found)

        if matches:
            score += details["weight"]
            findings.append(
                {
                    "category": category,
                    "weight": details["weight"],
                    "reason": details["reason"],
                    "matched_terms": sorted(set(matches)),
                }
            )

    message = classify_score(score)
    return {
        "risk_score": score,
        "classification": message["classification"],
        "confidence": message["confidence"],
        "findings": findings,
    }


def classify_score(score):
    if score >= 8:
        return {"classification": "Likely Phishing", "confidence": "High"}
    if score >= 4:
        return {"classification": "Suspicious", "confidence": "Medium"}
    return {"classification": "Low Risk", "confidence": "Low"}


def format_report(result):
    lines = [
        "-" * 55,
        "AI Phishing Email Detector",
        "-" * 55,
        f"Classification : {result['classification']}",
        f"Confidence     : {result['confidence']}",
        f"Risk Score     : {result['risk_score']}",
        "",
        "Findings:",
    ]

    if not result["findings"]:
        lines.append("- No suspicious phishing indicators were detected.")
    else:
        for finding in result["findings"]:
            terms = ", ".join(finding["matched_terms"])
            lines.append(f"- {finding['category']}: {finding['reason']}")
            lines.append(f"  Matched terms: {terms}")

    return "\n".join(lines)


def save_json(result, output_path):
    with Path(output_path).open("w", encoding="utf-8") as file:
        json.dump(result, file, indent=4)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Analyze email text for phishing indicators and explain the result."
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("-m", "--message", help="Email text to analyze")
    group.add_argument("-f", "--file", help="Path to a text file containing the email content")
    parser.add_argument("-o", "--output", help="Optional path to save JSON results")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.file:
        text = Path(args.file).read_text(encoding="utf-8")
    else:
        text = args.message

    result = analyze_email(text)
    print(format_report(result))

    if args.output:
        save_json(result, args.output)
        print(f"\nSaved JSON report to: {args.output}")


if __name__ == "__main__":
    main()
